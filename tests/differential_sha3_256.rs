//! Differential test suite comparing `cypherhash::sha3_256` (`Sha3_256`, `sha3_256`),
//! `HmacSha3_256`, and `SimpleHmac<Sha3_256>` against both RustCrypto `sha3::Sha3_256`
//! (plus `hmac::{SimpleHmac, SimpleHmacReset}<sha3::Sha3_256>`) and an independent textbook
//! NIST FIPS 202 `Keccak-p[1600, 24]` / RFC 2104 reference oracle across length sweeps,
//! boundary streaming splits, walking-bit avalanche, all byte values, PRNG fuzzing,
//! large payloads, const digests, and Merkle trees.

use cypherhash::MidstateDigest;
use cypherhash::hmac::{
    Hmac, HmacSha3_256, SimpleHmac, hmac, hmac_sha3_256, verify_hmac_sha3_256,
};
use cypherhash::sha3_256::{BLOCK_SIZE, DIGEST_SIZE, Sha3_256, sha3_256};
use hmac::{KeyInit, Mac, SimpleHmac as RefSimpleHmac, SimpleHmacReset as RefSimpleHmacReset};
use sha3::Digest as _;

type RefSimpleHmacSha3_256 = RefSimpleHmac<::sha3::Sha3_256>;
type RefResetHmacSha3_256 = RefSimpleHmacReset<::sha3::Sha3_256>;

fn external_sha3_256(msg: &[u8]) -> [u8; DIGEST_SIZE] {
    ::sha3::Sha3_256::digest(msg).into()
}

fn external_hmac_sha3_256(key: &[u8], msg: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut mac = <RefSimpleHmacSha3_256 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

const FIPS202_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const FIPS202_ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn fips202_ref(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut padded = data.to_vec();
    padded.push(0x06);
    while !padded.len().is_multiple_of(BLOCK_SIZE) {
        padded.push(0x00);
    }
    *padded.last_mut().unwrap() ^= 0x80;

    let mut a = [[0u64; 5]; 5];
    for block in padded.as_chunks::<BLOCK_SIZE>().0 {
        for (lane, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            a[lane % 5][lane / 5] ^= u64::from_le_bytes(*chunk);
        }
        for &rc in &FIPS202_RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
            }
            let mut d = [0u64; 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            for (x, &dx) in d.iter().enumerate() {
                for lane in &mut a[x] {
                    *lane ^= dx;
                }
            }
            let mut b = [[0u64; 5]; 5];
            for x in 0..5 {
                for y in 0..5 {
                    b[y][(2 * x + 3 * y) % 5] = a[x][y].rotate_left(FIPS202_ROT[x][y]);
                }
            }
            for x in 0..5 {
                for y in 0..5 {
                    a[x][y] = b[x][y] ^ ((!b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]);
                }
            }
            a[0][0] ^= rc;
        }
    }

    let mut out = [0u8; DIGEST_SIZE];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&a[i][0].to_le_bytes());
    }
    out
}

fn rfc2104_sha3_256_ref(key: &[u8], msg: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut k0 = [0u8; BLOCK_SIZE];
    if key.len() <= BLOCK_SIZE {
        k0[..key.len()].copy_from_slice(key);
    } else {
        k0[..DIGEST_SIZE].copy_from_slice(&fips202_ref(key));
    }

    let mut inner_in = Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner_in.extend(k0.iter().map(|b| b ^ 0x36));
    inner_in.extend_from_slice(msg);
    let inner = fips202_ref(&inner_in);

    let mut outer_in = Vec::with_capacity(BLOCK_SIZE + DIGEST_SIZE);
    outer_in.extend(k0.iter().map(|b| b ^ 0x5c));
    outer_in.extend_from_slice(&inner);
    fips202_ref(&outer_in)
}

fn hamming_distance(a: &[u8; DIGEST_SIZE], b: &[u8; DIGEST_SIZE]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let (chunks, rem) = buf.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }
}

#[test]
fn exhaustive_length_sweep_0_to_2048_against_sha3_crate_and_fips202_reference() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0001);
    let mut master = vec![0u8; 2048];
    rng.fill_bytes(&mut master);

    let mut reusable = Sha3_256::new();
    let mut ext_reusable = ::sha3::Sha3_256::new();

    for len in 0..=master.len() {
        let msg = &master[..len];
        let expected = external_sha3_256(msg);
        if len <= 1024 {
            assert_eq!(
                expected,
                fips202_ref(msg),
                "sha3 crate disagreed with FIPS 202 oracle at len={len}"
            );
        }
        assert_eq!(sha3_256(msg), expected, "one-shot mismatch at len={len}");

        let step = (len % 149) + 1;
        for chunk in msg.chunks(step) {
            reusable.update(chunk);
            ext_reusable.update(chunk);
        }
        let ext_out: [u8; DIGEST_SIZE] = ext_reusable.finalize_reset().into();
        assert_eq!(ext_out, expected);
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(
            reusable.finalize_reset(),
            expected,
            "streaming mismatch at len={len}, step={step}"
        );
    }
}

#[test]
fn boundary_three_chunk_partitions_against_fips202_reference() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0002);
    let mut data = [0u8; 274];
    rng.fill_bytes(&mut data);

    // Exhaustive 2-way and targeted 3-way splits around every rate boundary (`0, 136, 272`).
    let critical_lengths = [
        0usize, 1, 2, 64, 134, 135, 136, 137, 138, 270, 271, 272, 273, 274,
    ];
    let boundary_points = [
        0usize, 1, 2, 64, 133, 134, 135, 136, 137, 138, 269, 270, 271, 272, 273, 274,
    ];

    let mut count = 0usize;
    for &len in &critical_lengths {
        let msg = &data[..len];
        let expected = external_sha3_256(msg);
        assert_eq!(expected, fips202_ref(msg));
        assert_eq!(sha3_256(msg), expected);

        for i in 0..=len {
            let two_chunk = Sha3_256::new()
                .chain_update(&msg[..i])
                .chain_update(&msg[i..])
                .finalize();
            assert_eq!(two_chunk, expected, "2-chunk split ({i}) len={len}");
            count += 1;
        }

        for &i in boundary_points.iter().filter(|&&p| p <= len) {
            for &j in boundary_points.iter().filter(|&&p| p >= i && p <= len) {
                let three_chunk = Sha3_256::new()
                    .chain_update(&msg[..i])
                    .chain_update(&msg[i..j])
                    .chain_update(&msg[j..])
                    .finalize();
                assert_eq!(three_chunk, expected, "3-chunk split ({i}, {j}) len={len}");
                count += 1;
            }
        }
    }
    assert!(count > 2_500);
}

#[test]
fn walking_bits_and_avalanche_against_fips202_reference() {
    let mut total_hd = 0u64;
    let mut samples = 0u64;

    for &len in &[135usize, 136, 137] {
        let zeros = vec![0x00u8; len];
        let ones = vec![0xffu8; len];
        let base_zero = sha3_256(&zeros);
        let base_one = sha3_256(&ones);
        assert_eq!(base_zero, external_sha3_256(&zeros));
        assert_eq!(base_one, external_sha3_256(&ones));
        assert_eq!(base_zero, fips202_ref(&zeros));
        assert_eq!(base_one, fips202_ref(&ones));

        for bit in 0..(len * 8) {
            let mut walk1 = zeros.clone();
            walk1[bit / 8] |= 1u8 << (bit % 8);
            let d1 = sha3_256(&walk1);
            assert_eq!(d1, external_sha3_256(&walk1));
            assert_eq!(d1, fips202_ref(&walk1));
            let hd1 = hamming_distance(&base_zero, &d1);
            assert!((70..=186).contains(&hd1), "len={len} bit={bit} hd={hd1}");
            total_hd += hd1 as u64;

            let mut walk0 = ones.clone();
            walk0[bit / 8] &= !(1u8 << (bit % 8));
            let d0 = sha3_256(&walk0);
            assert_eq!(d0, external_sha3_256(&walk0));
            assert_eq!(d0, fips202_ref(&walk0));
            let hd0 = hamming_distance(&base_one, &d0);
            assert!((70..=186).contains(&hd0), "len={len} bit={bit} hd={hd0}");
            total_hd += hd0 as u64;

            samples += 2;
        }
    }

    let mean_hd = total_hd as f64 / samples as f64;
    assert!(
        (124.0..=132.0).contains(&mean_hd),
        "unexpected SHA3-256 mean bit avalanche: {mean_hd:.3}"
    );
}

#[test]
fn all_byte_values_across_rate_boundaries() {
    let lengths = [1usize, 32, 64, 134, 135, 136, 137, 271, 272, 273];
    for byte in 0u8..=u8::MAX {
        let buf = [byte; 273];
        for &len in &lengths {
            let slice = &buf[..len];
            let expected = external_sha3_256(slice);
            assert_eq!(expected, fips202_ref(slice));
            assert_eq!(sha3_256(slice), expected, "byte={byte:#04x} len={len}");
        }
    }
}

#[test]
fn prng_differential_fuzz_streaming_clone_reset_midstate() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0005);
    let mut reusable = Sha3_256::new();
    let mut ext_reusable = ::sha3::Sha3_256::new();
    let hotspots = [0usize, 1, 64, 134, 135, 136, 137, 271, 272, 273, 408, 409];

    for case in 0..800usize {
        let r = rng.next_u64() as usize;
        let len = if case.is_multiple_of(3) {
            hotspots[r % hotspots.len()]
        } else {
            r % 1025
        };
        let mut msg = vec![0u8; len];
        rng.fill_bytes(&mut msg);

        let expected = external_sha3_256(&msg);
        assert_eq!(expected, fips202_ref(&msg));
        assert_eq!(sha3_256(&msg), expected, "fuzz #{case} len={len}");

        let mut offset = 0usize;
        let mut forked: Option<(Sha3_256, usize)> = None;
        let mut midstate_snap: Option<([u64; 25], usize)> = None;

        while offset < len {
            if rng.next_u64() & 3 == 0 {
                reusable.update(&[]);
            }
            let step = ((rng.next_u64() as usize) % 200) + 1;
            let end = (offset + step).min(len);
            reusable.update(&msg[offset..end]);
            ext_reusable.update(&msg[offset..end]);
            offset = end;

            if forked.is_none() && offset >= len / 2 {
                forked = Some((reusable.clone(), offset));
            }
            if midstate_snap.is_none() && offset > 0 && offset.is_multiple_of(BLOCK_SIZE) {
                midstate_snap = Some((reusable.midstate(), offset));
            }
        }

        let ext_out: [u8; DIGEST_SIZE] = ext_reusable.finalize_reset().into();
        assert_eq!(ext_out, expected);
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(reusable.finalize_reset(), expected);
        assert_eq!(reusable.bytes_hashed(), 0);

        if let Some((mut fork_hasher, fork_pos)) = forked {
            let suffix = b"-sha3-fork-suffix";
            fork_hasher.update(suffix);
            let mut fork_msg = msg[..fork_pos].to_vec();
            fork_msg.extend_from_slice(suffix);
            assert_eq!(fork_hasher.finalize(), external_sha3_256(&fork_msg));
        }

        if let Some((mid, aligned_off)) = midstate_snap {
            let resumed = Sha3_256::from_midstate(mid, aligned_off as u64)
                .chain_update(&msg[aligned_off..])
                .finalize();
            assert_eq!(resumed, expected, "fuzz #{case} midstate offset={aligned_off}");
        }
    }
}

#[test]
fn large_payloads_up_to_1_mib_against_fips202_reference() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0006);
    let mut payload = vec![0u8; 1024 * 1024];
    rng.fill_bytes(&mut payload);

    for &size in &[1024usize, 4096, 65_536, 262_144, 1_048_576] {
        let slice = &payload[..size];
        let expected = external_sha3_256(slice);
        assert_eq!(expected, fips202_ref(slice));
        assert_eq!(sha3_256(slice), expected, "one-shot size={size}");

        let mut stream = Sha3_256::new();
        for chunk in slice.chunks(4093) {
            stream.update(chunk);
        }
        assert_eq!(stream.finalize(), expected, "stream size={size}");
    }
}

#[test]
fn differential_hmac_sha3_256_key_and_message_boundaries() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0007);
    let mut key_pool = [0u8; 280];
    let mut msg_pool = [0u8; 273];
    rng.fill_bytes(&mut key_pool);
    rng.fill_bytes(&mut msg_pool);

    let msg_lengths = [0usize, 1, 32, 103, 104, 135, 136, 137, 271, 272, 273];
    for klen in 0..=280 {
        let key = &key_pool[..klen];
        let mut mac = HmacSha3_256::new(key);
        let mut ref_reset = <RefResetHmacSha3_256 as KeyInit>::new_from_slice(key).unwrap();
        for &mlen in &msg_lengths {
            let msg = &msg_pool[..mlen];
            let expected = external_hmac_sha3_256(key, msg);
            assert_eq!(expected, rfc2104_sha3_256_ref(key, msg));

            Mac::update(&mut ref_reset, msg);
            let exp_reset: [u8; DIGEST_SIZE] = ref_reset.finalize_reset().into_bytes().into();
            assert_eq!(exp_reset, expected);

            assert_eq!(hmac_sha3_256(key, msg), expected, "klen={klen} mlen={mlen}");
            assert_eq!(hmac::<cypherhash::Sha3_256>(key, msg), expected);
            assert_eq!(SimpleHmac::<cypherhash::Sha3_256>::mac(key, msg), expected);
            assert!(verify_hmac_sha3_256(key, msg, &expected));

            mac.update(msg);
            assert_eq!(mac.finalize_reset(), expected);
        }
    }

    // Verify `Hmac<Sha3_256>` midstate fork across rate boundary.
    let key = &key_pool[..140];
    let msg = &msg_pool[..273];
    let prefix = Hmac::<cypherhash::Sha3_256>::new(key).chain_update(&msg[..136]);
    let resumed =
        Hmac::<cypherhash::Sha3_256>::from_midstate(prefix.midstate(), prefix.bytes_hashed())
            .chain_update(&msg[136..])
            .finalize();
    assert_eq!(resumed, external_hmac_sha3_256(key, msg));
}

#[test]
fn const_compile_time_digests_match_sha3_crate() {
    const C0: [u8; DIGEST_SIZE] = sha3_256(b"");
    const C135: [u8; DIGEST_SIZE] = sha3_256(&[0x61; 135]);
    const C136: [u8; DIGEST_SIZE] = sha3_256(&[0x61; 136]);
    const C137: [u8; DIGEST_SIZE] = sha3_256(&[0x61; 137]);
    const C_CHAIN: [u8; DIGEST_SIZE] = Sha3_256::new()
        .chain_update(b"compile-")
        .chain_update(b"time-")
        .chain_update(
            b"const-sha3-256-evaluation-spanning-well-past-a-full-136-byte-keccak-rate-block-\
              to-verify-const-absorb-permute-and-squeeze-against-rustcrypto-sha3!",
        )
        .finalize();

    assert_eq!(C0, external_sha3_256(b""));
    assert_eq!(C135, external_sha3_256(&[0x61; 135]));
    assert_eq!(C136, external_sha3_256(&[0x61; 136]));
    assert_eq!(C137, external_sha3_256(&[0x61; 137]));
    assert_eq!(
        C_CHAIN,
        external_sha3_256(
            b"compile-time-const-sha3-256-evaluation-spanning-well-past-a-full-136-byte-keccak-\
              rate-block-to-verify-const-absorb-permute-and-squeeze-against-rustcrypto-sha3!"
        )
    );
}

#[test]
fn merkle_tree_256_leaves_sha3_256_differential() {
    let mut rng = SplitMix64::new(0x0202_2560_2026_0008);
    let mut layer = Vec::with_capacity(256);

    for i in 0..256usize {
        let mut leaf = vec![0u8; (i * 19) % 290];
        rng.fill_bytes(&mut leaf);
        let d = sha3_256(&leaf);
        assert_eq!(d, external_sha3_256(&leaf));
        assert_eq!(d, fips202_ref(&leaf));
        layer.push(d);
    }

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.as_chunks::<2>().0 {
            let mut concat = [0u8; 64];
            concat[..32].copy_from_slice(&pair[0]);
            concat[32..].copy_from_slice(&pair[1]);
            let node = Sha3_256::new()
                .chain_update(&pair[0])
                .chain_update(&pair[1])
                .finalize();
            assert_eq!(node, external_sha3_256(&concat));
            assert_eq!(node, fips202_ref(&concat));
            next.push(node);
        }
        layer = next;
    }

    assert_eq!(layer.len(), 1);
}
