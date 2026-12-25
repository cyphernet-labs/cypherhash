//! First-principles RFC 2104 / FIPS PUB 198-1 audit, key-schedule algebraic identities,
//! constant-time tag verification, and custom-`Digest` extensibility tests for generic `Hmac<H>`.

use core::mem::size_of;
use cypherhash::hmac::{
    Hmac, HmacRipemd160, HmacSha3_256, HmacSha256, IPAD, OPAD, SimpleHmac, ct_eq, hmac,
    hmac_ripemd160, hmac_sha3_256, hmac_sha256, verify_hmac, verify_hmac_ripemd160,
    verify_hmac_ripemd160_truncated, verify_hmac_sha3_256, verify_hmac_sha3_256_truncated,
    verify_hmac_sha256, verify_hmac_sha256_truncated, verify_hmac_slice, verify_hmac_truncated,
};
use cypherhash::{Digest, MidstateDigest, Ripemd160, Sha3_256, Sha256};

/// Literal textbook RFC 2104 oracle written generically over any `H: Digest`:
/// `H((K_0 ^ 0x5c) || H((K_0 ^ 0x36) || m))`.
fn textbook_hmac<H: Digest>(key: &[u8], msg: &[u8]) -> H::Output {
    let mut k0 = vec![0u8; H::BLOCK_SIZE];
    if key.len() <= H::BLOCK_SIZE {
        k0[..key.len()].copy_from_slice(key);
    } else {
        let hk = H::digest(key);
        k0[..H::DIGEST_SIZE].copy_from_slice(hk.as_ref());
    }

    let mut inner_input = Vec::with_capacity(H::BLOCK_SIZE + msg.len());
    for &b in &k0 {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(msg);
    let inner_hash = H::digest(&inner_input);

    let mut outer_input = Vec::with_capacity(H::BLOCK_SIZE + H::DIGEST_SIZE);
    for &b in &k0 {
        outer_input.push(b ^ 0x5c);
    }
    outer_input.extend_from_slice(inner_hash.as_ref());
    H::digest(&outer_input)
}

#[test]
fn rfc2104_constants_and_in_place_pad_flip_exhaustive() {
    assert_eq!(IPAD, 0x36);
    assert_eq!(OPAD, 0x5c);
    assert_eq!(Hmac::<Sha256>::BLOCK_SIZE, 64);
    assert_eq!(Hmac::<Sha256>::DIGEST_SIZE, 32);
    assert_eq!(Hmac::<Sha3_256>::BLOCK_SIZE, 136);
    assert_eq!(Hmac::<Sha3_256>::DIGEST_SIZE, 32);
    assert_eq!(Hmac::<Ripemd160>::BLOCK_SIZE, 64);
    assert_eq!(Hmac::<Ripemd160>::DIGEST_SIZE, 20);
    assert_eq!(HmacSha256::BLOCK_SIZE, 64);
    assert_eq!(HmacSha256::DIGEST_SIZE, 32);
    assert_eq!(HmacSha3_256::BLOCK_SIZE, 136);
    assert_eq!(HmacSha3_256::DIGEST_SIZE, 32);
    assert_eq!(HmacRipemd160::BLOCK_SIZE, 64);
    assert_eq!(HmacRipemd160::DIGEST_SIZE, 20);

    // `ct_eq` remains `const`-evaluatable at compile time.
    const CT_SAME: bool = ct_eq(b"constant-time-tag", b"constant-time-tag");
    const CT_DIFF: bool = !ct_eq(b"constant-time-tag", b"constant-time-tah");
    const CT_LEN: bool = !ct_eq(b"short", b"shorter");
    const { assert!(CT_SAME && CT_DIFF && CT_LEN) };

    // IPAD and OPAD differ in exactly 4 of 8 bits (RFC 2104 Section 2 design criterion).
    assert_eq!((IPAD ^ OPAD).count_ones(), 4);

    // Exhaustive proof that flipping in place via `^= (IPAD ^ OPAD)` produces `k ^ OPAD` for every byte.
    for k in 0u8..=u8::MAX {
        let ipad_b = k ^ IPAD;
        let opad_b = ipad_b ^ (IPAD ^ OPAD);
        assert_eq!(opad_b, k ^ OPAD);
    }
}

fn assert_textbook_sweep<H: MidstateDigest>() {
    let keys: &[&[u8]] = &[
        b"",
        b"\x0b",
        b"Jefe",
        &[0xaa; 20],
        &[0x42; 32],
        &[0x5a; 63],
        &[0xa5; 64],
        &[0x3c; 65],
        &[0xf0; 131],
    ];
    let msg_buf: Vec<u8> = (0..512)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        .collect();

    for &key in keys {
        let mut mac = Hmac::<H>::new(key);
        for len in 0..=512 {
            let msg = &msg_buf[..len];
            let expected = textbook_hmac::<H>(key, msg);

            assert_eq!(
                hmac::<H>(key, msg),
                expected,
                "{} one-shot k={} m={len}",
                H::NAME,
                key.len()
            );

            mac.update(msg);
            assert_eq!(mac.bytes_hashed(), len as u64);
            assert_eq!(mac.finalize_reset(), expected);
            assert_eq!(mac.bytes_hashed(), 0);
        }
    }
}

#[test]
fn textbook_oracle_sweep_0_to_512_bytes() {
    assert_textbook_sweep::<Sha256>();
    assert_textbook_sweep::<Sha3_256>();
    assert_textbook_sweep::<Ripemd160>();

    // Convenience aliases forward identically to generic `hmac::<H>`.
    assert_eq!(
        hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog"),
        hmac::<Sha256>(b"key", b"The quick brown fox jumps over the lazy dog")
    );
    assert_eq!(
        hmac_sha3_256(b"key", b"The quick brown fox jumps over the lazy dog"),
        hmac::<Sha3_256>(b"key", b"The quick brown fox jumps over the lazy dog")
    );
    assert_eq!(
        hmac_ripemd160(b"key", b"The quick brown fox jumps over the lazy dog"),
        hmac::<Ripemd160>(b"key", b"The quick brown fox jumps over the lazy dog")
    );
}

fn assert_key_normalization_identities<H: MidstateDigest>() {
    let msg = b"Algebraic key normalization test across block boundary!";
    let b = H::BLOCK_SIZE;

    // 1. Right-padding any key of length `0..B` with `0x00` bytes up to `B` bytes yields the exact same K_0.
    for klen in 0..b {
        let raw_key: Vec<u8> = (0..klen)
            .map(|i| (i as u8).wrapping_mul(19).wrapping_add(1))
            .collect();
        let mut padded = vec![0u8; b];
        padded[..klen].copy_from_slice(&raw_key);

        assert_eq!(hmac::<H>(&raw_key, msg), hmac::<H>(&padded, msg));
        assert_eq!(
            Hmac::<H>::new(&raw_key).key_states(),
            Hmac::<H>::new(&padded).key_states()
        );

        // Appending a non-zero byte (0x01) MUST produce a distinct key schedule and MAC.
        let mut non_zero_ext = raw_key.clone();
        non_zero_ext.push(0x01);
        assert_ne!(hmac::<H>(&raw_key, msg), hmac::<H>(&non_zero_ext, msg));
    }

    // 2. Keys strictly longer than `B` bytes (`B + 1 ..= B + 136`) are equivalent to `H::digest(key)`,
    //    whereas a `B`-byte key is used verbatim and MUST NOT be hashed!
    let exact_b = vec![0x7bu8; b];
    assert_ne!(
        hmac::<H>(&exact_b, msg),
        hmac::<H>(H::digest(&exact_b).as_ref(), msg)
    );

    for klen in (b + 1)..=(b + 136) {
        let long_key: Vec<u8> = (0..klen)
            .map(|i| (i as u8).wrapping_mul(53).wrapping_add(7))
            .collect();
        let hashed_key = H::digest(&long_key);

        assert_eq!(
            hmac::<H>(&long_key, msg),
            hmac::<H>(hashed_key.as_ref(), msg)
        );
        assert_eq!(
            Hmac::<H>::new(&long_key).key_states(),
            Hmac::<H>::new(hashed_key.as_ref()).key_states()
        );
    }
}

#[test]
fn rfc2104_key_normalization_identities() {
    assert_key_normalization_identities::<Sha256>();
    assert_key_normalization_identities::<Sha3_256>();
    assert_key_normalization_identities::<Ripemd160>();
}

#[test]
fn footprint_and_debug_secret_redaction() {
    assert_eq!(size_of::<Hmac<Sha256>>(), size_of::<Sha256>() + 64);
    assert_eq!(size_of::<Hmac<Sha256>>(), 168);
    assert_eq!(size_of::<Hmac<Sha3_256>>(), size_of::<Sha3_256>() + 400);
    assert_eq!(size_of::<Hmac<Ripemd160>>(), size_of::<Ripemd160>() + 40);
    assert!(size_of::<Hmac<Ripemd160>>() <= 136);
    assert_eq!(size_of::<HmacSha256>(), size_of::<Hmac<Sha256>>());
    assert_eq!(size_of::<HmacSha3_256>(), size_of::<Hmac<Sha3_256>>());
    assert_eq!(size_of::<HmacRipemd160>(), size_of::<Hmac<Ripemd160>>());

    let secret_key = b"TOP_SECRET_MASTER_HMAC_KEY_DO_NOT_LOG_1234567890";
    let mut mac256 = Hmac::<Sha256>::new(secret_key);
    mac256.update(b"payload");
    let dbg256 = format!("{mac256:?}");
    assert!(dbg256.contains("Hmac"));
    assert!(dbg256.contains("SHA-256"));
    assert!(dbg256.contains("bytes_hashed: 7"));
    assert!(!dbg256.contains("ipad_state"));
    assert!(!dbg256.contains("opad_state"));
    assert!(!dbg256.contains("TOP_SECRET"));
    let (ipad256, opad256) = mac256.key_states();
    assert!(!dbg256.contains(&ipad256[0].to_string()));
    assert!(!dbg256.contains(&opad256[0].to_string()));

    let mut mac160 = Hmac::<Ripemd160>::new(secret_key);
    mac160.update(b"payload12");
    let dbg160 = format!("{mac160:?}");
    assert!(dbg160.contains("Hmac"));
    assert!(dbg160.contains("RIPEMD-160"));
    assert!(dbg160.contains("bytes_hashed: 9"));
    assert!(!dbg160.contains("ipad_state"));
    assert!(!dbg160.contains("opad_state"));
    let (ipad160, opad160) = mac160.key_states();
    assert!(!dbg160.contains(&ipad160[0].to_string()));
    assert!(!dbg160.contains(&opad160[0].to_string()));

    let mut mac_sha3 = Hmac::<Sha3_256>::new(secret_key);
    mac_sha3.update(b"payload123");
    let dbg_sha3 = format!("{mac_sha3:?}");
    assert!(dbg_sha3.contains("Hmac"));
    assert!(dbg_sha3.contains("SHA3-256"));
    assert!(dbg_sha3.contains("bytes_hashed: 10"));
    assert!(!dbg_sha3.contains("ipad_state"));
    assert!(!dbg_sha3.contains("opad_state"));
    assert!(!dbg_sha3.contains("TOP_SECRET"));
    let (ipad3, opad3) = mac_sha3.key_states();
    assert!(!dbg_sha3.contains(&ipad3[0].to_string()));
    assert!(!dbg_sha3.contains(&opad3[0].to_string()));

    let simple_dbg = format!("{:?}", SimpleHmac::<Sha3_256>::new(secret_key));
    assert!(simple_dbg.contains("SimpleHmac"));
    assert!(simple_dbg.contains("SHA3-256"));
    assert!(!simple_dbg.contains("iengine"));
    assert!(!simple_dbg.contains("oengine"));
    assert!(!simple_dbg.contains("TOP_SECRET"));
}

#[test]
fn constant_time_verification_exhaustive_bit_flips_and_truncation() {
    let key = b"constant-time-verification-key";
    let msg = b"authenticated message body spanning more than one 64-byte block of input data!";

    let tag256 = hmac::<Sha256>(key, msg);
    let tag_sha3 = hmac::<Sha3_256>(key, msg);
    let tag160 = hmac::<Ripemd160>(key, msg);

    assert!(Hmac::<Sha256>::new(key).chain_update(msg).verify(&tag256));
    assert!(
        Hmac::<Sha256>::new(key)
            .chain_update(msg)
            .verify_slice(&tag256)
    );
    assert!(verify_hmac::<Sha256>(key, msg, &tag256));
    assert!(verify_hmac_slice::<Sha256>(key, msg, &tag256));
    assert!(verify_hmac_sha256(key, msg, &tag256));

    assert!(Hmac::<Sha3_256>::new(key).chain_update(msg).verify(&tag_sha3));
    assert!(verify_hmac::<Sha3_256>(key, msg, &tag_sha3));
    assert!(verify_hmac_slice::<Sha3_256>(key, msg, &tag_sha3));
    assert!(verify_hmac_sha3_256(key, msg, &tag_sha3));
    assert!(SimpleHmac::<Sha3_256>::new(key).chain_update(msg).verify(&tag_sha3));

    assert!(
        Hmac::<Ripemd160>::new(key)
            .chain_update(msg)
            .verify(&tag160)
    );
    assert!(
        Hmac::<Ripemd160>::new(key)
            .chain_update(msg)
            .verify_slice(&tag160)
    );
    assert!(verify_hmac::<Ripemd160>(key, msg, &tag160));
    assert!(verify_hmac_slice::<Ripemd160>(key, msg, &tag160));
    assert!(verify_hmac_ripemd160(key, msg, &tag160));

    // Flipping any single bit among all 256 bits of HMAC-SHA-256 MUST fail verification.
    for bit in 0..256 {
        let mut forged = tag256;
        forged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!ct_eq(&tag256, &forged), "ct_eq accepted bit flip {bit}");
        assert!(!verify_hmac::<Sha256>(key, msg, &forged));
        assert!(!verify_hmac_slice::<Sha256>(key, msg, &forged));
        assert!(!verify_hmac_sha256(key, msg, &forged));
        assert!(!Hmac::<Sha256>::new(key).chain_update(msg).verify(&forged));
        assert!(
            !Hmac::<Sha256>::new(key)
                .chain_update(msg)
                .verify_slice(&forged)
        );
    }

    // Flipping any single bit among all 256 bits of HMAC-SHA3-256 MUST fail verification.
    for bit in 0..256 {
        let mut forged = tag_sha3;
        forged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!verify_hmac::<Sha3_256>(key, msg, &forged));
        assert!(!verify_hmac_sha3_256(key, msg, &forged));
        assert!(!SimpleHmac::<Sha3_256>::new(key).chain_update(msg).verify(&forged));
    }

    // Flipping any single bit among all 160 bits of HMAC-RIPEMD-160 MUST fail verification.
    for bit in 0..160 {
        let mut forged = tag160;
        forged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!ct_eq(&tag160, &forged), "ct_eq accepted bit flip {bit}");
        assert!(!verify_hmac::<Ripemd160>(key, msg, &forged));
        assert!(!verify_hmac_slice::<Ripemd160>(key, msg, &forged));
        assert!(!verify_hmac_ripemd160(key, msg, &forged));
        assert!(
            !Hmac::<Ripemd160>::new(key)
                .chain_update(msg)
                .verify(&forged)
        );
        assert!(
            !Hmac::<Ripemd160>::new(key)
                .chain_update(msg)
                .verify_slice(&forged)
        );
    }

    // Truncated verification: 0-byte empty prefix MUST be rejected (prevents vacuous forgery).
    assert!(!verify_hmac_truncated::<Sha256>(key, msg, b""));
    assert!(!verify_hmac_sha256_truncated(key, msg, b""));
    assert!(!Hmac::<Sha256>::new(key).chain_update(msg).verify_truncated(b""));
    assert!(!verify_hmac_truncated::<Ripemd160>(key, msg, b""));
    assert!(!verify_hmac_ripemd160_truncated(key, msg, b""));
    assert!(
        !Hmac::<Ripemd160>::new(key)
            .chain_update(msg)
            .verify_truncated(b"")
    );

    // Valid prefixes 1..=DIGEST_SIZE succeed; flipping the last byte of any prefix fails;
    // verify_slice ONLY accepts exact full length.
    for tlen in 1..=32 {
        let prefix = &tag256[..tlen];
        assert!(verify_hmac_truncated::<Sha256>(key, msg, prefix));
        assert!(verify_hmac_sha256_truncated(key, msg, prefix));
        assert!(
            Hmac::<Sha256>::new(key)
                .chain_update(msg)
                .verify_truncated(prefix)
        );
        assert_eq!(verify_hmac_slice::<Sha256>(key, msg, prefix), tlen == 32);

        let mut bad_prefix = prefix.to_vec();
        *bad_prefix.last_mut().unwrap() ^= 0x01;
        assert!(!verify_hmac_truncated::<Sha256>(key, msg, &bad_prefix));
    }

    for tlen in 1..=20 {
        let prefix = &tag160[..tlen];
        assert!(verify_hmac_truncated::<Ripemd160>(key, msg, prefix));
        assert!(verify_hmac_ripemd160_truncated(key, msg, prefix));
        assert!(
            Hmac::<Ripemd160>::new(key)
                .chain_update(msg)
                .verify_truncated(prefix)
        );
        assert_eq!(verify_hmac_slice::<Ripemd160>(key, msg, prefix), tlen == 20);

        let mut bad_prefix = prefix.to_vec();
        *bad_prefix.last_mut().unwrap() ^= 0x80;
        assert!(!verify_hmac_truncated::<Ripemd160>(key, msg, &bad_prefix));
    }

    // Overlong tags (> DIGEST_SIZE) MUST be rejected by both verify_slice and verify_truncated.
    let mut overlong256 = tag256.to_vec();
    overlong256.push(0x00);
    assert!(!verify_hmac_truncated::<Sha256>(key, msg, &overlong256));
    assert!(!verify_hmac_slice::<Sha256>(key, msg, &overlong256));

    let mut overlong_sha3 = tag_sha3.to_vec();
    overlong_sha3.push(0x00);
    assert!(!verify_hmac_sha3_256_truncated(key, msg, b""));
    assert!(!verify_hmac_sha3_256_truncated(key, msg, &overlong_sha3));
    assert!(!verify_hmac_slice::<Sha3_256>(key, msg, &overlong_sha3));
    for tlen in 1..=32 {
        assert!(verify_hmac_sha3_256_truncated(key, msg, &tag_sha3[..tlen]));
    }

    let mut overlong160 = tag160.to_vec();
    overlong160.push(0x00);
    assert!(!verify_hmac_truncated::<Ripemd160>(key, msg, &overlong160));
    assert!(!verify_hmac_slice::<Ripemd160>(key, msg, &overlong160));
}

#[test]
fn generic_hmac_state_lifecycle_fork_reset_and_midstate() {
    let key = b"generic-wrapper-test-key-0123456789";
    let part1 = b"first message segment across ";
    let part2 = b"a 64-byte compression block boundary with trailing remainder bytes!";
    let mut full = Vec::new();
    full.extend_from_slice(part1);
    full.extend_from_slice(part2);

    let expected256 = hmac::<Sha256>(key, &full);
    let expected160 = hmac::<Ripemd160>(key, &full);

    let mut g256 = Hmac::<Sha256>::new(key);
    assert_eq!(g256.bytes_hashed(), 0);
    g256.update(part1);
    let mut fork256 = g256.clone();
    g256.update(part2);
    assert_eq!(g256.bytes_hashed(), full.len() as u64);
    assert!(g256.verify_reset(&expected256));
    assert_eq!(g256.bytes_hashed(), 0);

    // After verify_reset, `g256` is ready to authenticate a new message without re-keying.
    g256.update(b"second message");
    assert_eq!(g256.finalize(), hmac::<Sha256>(key, b"second message"));

    // Cloned fork remained independent at `part1`.
    fork256.update(b"different suffix");
    let mut alt = part1.to_vec();
    alt.extend_from_slice(b"different suffix");
    let (ipad, opad) = fork256.key_states();
    assert_eq!(fork256.finalize(), hmac::<Sha256>(key, &alt));
    assert_eq!(
        Hmac::<Sha256>::from_key_states(ipad, opad)
            .chain_update(&full)
            .finalize(),
        expected256
    );

    let mut g160 = Hmac::<Ripemd160>::new(key);
    g160.update(part1);
    g160.reset();
    assert_eq!(g160.bytes_hashed(), 0);
    g160.update(part1);
    g160.update(part2);
    assert!(g160.verify_reset(&expected160));
    let (ipad160, opad160) = g160.key_states();
    assert_eq!(
        Hmac::<Ripemd160>::from_key_states(ipad160, opad160)
            .chain_update(&full)
            .finalize(),
        expected160
    );
}

// ============================================================================
// Custom external `Digest` implementations proving `Hmac<H>` is 100% generic:
// 1. `WideHash384`: 128-byte blocks (`B = 128`) and 48-byte digests (`L = 48`),
//    matching SHA-384 / SHA-512 block geometry (`[u8; 128]` / `[u64; 8]`).
// 2. `DenseDigest60`: 64-byte blocks (`B = 64`) and 60-byte digests (`L = 60 >= 56`),
//    forcing outer `H((K_0 ^ opad) || inner_digest)` padding to span 2 blocks!
// ============================================================================

#[derive(Clone)]
struct WideHash384 {
    state: [u64; 8],
    buffer: [u8; 128],
    bytes_hashed: u64,
}

impl Default for WideHash384 {
    fn default() -> Self {
        Self::new()
    }
}

impl WideHash384 {
    const IV: [u64; 8] = [
        0xcbbb_9d5d_c105_9ed8,
        0x629a_292a_367c_d507,
        0x9159_015a_3070_dd17,
        0x152f_ecd8_f70e_5939,
        0x6733_2667_ffc0_0b31,
        0x8eb4_4a87_6858_1511,
        0xdb0c_2e0d_64f9_8fa7,
        0x47b5_481d_befa_4fa4,
    ];

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        for (i, chunk) in block.as_chunks::<16>().0.iter().enumerate() {
            let lo = u64::from_be_bytes(chunk[..8].try_into().unwrap());
            let hi = u64::from_be_bytes(chunk[8..].try_into().unwrap());
            state[i] = state[i]
                .wrapping_add(lo)
                .rotate_left(13)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ hi.rotate_right(7);
            state[(i + 3) & 7] = state[(i + 3) & 7].wrapping_add(state[i].rotate_left(29));
        }
    }
}

impl Digest for WideHash384 {
    const NAME: &'static str = "WideHash-384";

    type Output = [u8; 48];
    type Block = [u8; 128];

    fn new() -> Self {
        Self {
            state: Self::IV,
            buffer: [0u8; 128],
            bytes_hashed: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        let buffered = (self.bytes_hashed as usize) & 127;
        self.bytes_hashed += data.len() as u64;

        if buffered != 0 {
            let needed = 128 - buffered;
            if data.len() < needed {
                self.buffer[buffered..buffered + data.len()].copy_from_slice(data);
                return;
            }
            let (head, tail) = data.split_at(needed);
            self.buffer[buffered..].copy_from_slice(head);
            Self::compress(&mut self.state, &self.buffer);
            data = tail;
        }

        let (blocks, rem) = data.as_chunks::<128>();
        for block in blocks {
            Self::compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
        }
    }

    fn finalize(mut self) -> Self::Output {
        let buffered = (self.bytes_hashed as usize) & 127;
        let bit_len = (self.bytes_hashed as u128) << 3;
        self.buffer[buffered] = 0x80;
        if buffered >= 112 {
            self.buffer[buffered + 1..].fill(0);
            Self::compress(&mut self.state, &self.buffer);
            self.buffer = [0u8; 128];
        } else {
            self.buffer[buffered + 1..112].fill(0);
        }
        self.buffer[112..128].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.buffer);

        let mut out = [0u8; 48];
        for (i, word) in self.state[..6].iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl MidstateDigest for WideHash384 {
    type State = [u64; 8];

    fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    fn midstate(&self) -> Self::State {
        self.state
    }

    fn from_midstate(state: Self::State, bytes_compressed: u64) -> Self {
        assert_eq!(bytes_compressed % 128, 0);
        Self {
            state,
            buffer: [0u8; 128],
            bytes_hashed: bytes_compressed,
        }
    }
}

#[derive(Clone)]
struct DenseDigest60 {
    state: [u32; 15],
    buffer: [u8; 64],
    bytes_hashed: u64,
}

impl Default for DenseDigest60 {
    fn default() -> Self {
        Self::new()
    }
}

impl DenseDigest60 {
    fn compress(state: &mut [u32; 15], block: &[u8; 64]) {
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(chunk);
            let idx = i % 15;
            state[idx] = state[idx]
                .wrapping_add(w)
                .rotate_left(11)
                .wrapping_mul(0x85eb_ca6b);
            state[(idx + 7) % 15] ^= state[idx].rotate_right(5);
        }
    }
}

impl Digest for DenseDigest60 {
    const NAME: &'static str = "DenseDigest-480";

    // `L = 60` bytes inside `B = 64`-byte blocks (`60 >= 56`), so outer `HMAC` padding
    // (`(K_0 ^ opad) || inner_digest`) spans TWO outer blocks instead of one!
    type Output = [u8; 60];
    type Block = [u8; 64];

    fn new() -> Self {
        Self {
            state: core::array::from_fn(|i| {
                0x6a09_e667u32.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9))
            }),
            buffer: [0u8; 64],
            bytes_hashed: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        let buffered = (self.bytes_hashed as usize) & 63;
        self.bytes_hashed += data.len() as u64;

        if buffered != 0 {
            let needed = 64 - buffered;
            if data.len() < needed {
                self.buffer[buffered..buffered + data.len()].copy_from_slice(data);
                return;
            }
            let (head, tail) = data.split_at(needed);
            self.buffer[buffered..].copy_from_slice(head);
            Self::compress(&mut self.state, &self.buffer);
            data = tail;
        }

        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            Self::compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
        }
    }

    fn finalize(mut self) -> Self::Output {
        let buffered = (self.bytes_hashed as usize) & 63;
        let bit_len = self.bytes_hashed << 3;
        self.buffer[buffered] = 0x80;
        if buffered >= 56 {
            self.buffer[buffered + 1..].fill(0);
            Self::compress(&mut self.state, &self.buffer);
            self.buffer = [0u8; 64];
        } else {
            self.buffer[buffered + 1..56].fill(0);
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_le_bytes());
        Self::compress(&mut self.state, &self.buffer);

        let mut out = [0u8; 60];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

impl MidstateDigest for DenseDigest60 {
    type State = [u32; 15];

    fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    fn midstate(&self) -> Self::State {
        self.state
    }

    fn from_midstate(state: Self::State, bytes_compressed: u64) -> Self {
        assert_eq!(bytes_compressed % 64, 0);
        Self {
            state,
            buffer: [0u8; 64],
            bytes_hashed: bytes_compressed,
        }
    }
}

#[test]
fn custom_external_hashes_work_with_generic_hmac_zero_changes() {
    // 1. 128-byte block / 48-byte digest (`WideHash384`): verifies key normalization boundary
    //    is at `B = 128` (NOT hardcoded 64!) and streaming/reset/truncation all hold.
    assert_eq!(Hmac::<WideHash384>::BLOCK_SIZE, 128);
    assert_eq!(Hmac::<WideHash384>::DIGEST_SIZE, 48);
    assert_key_normalization_identities::<WideHash384>();
    assert_textbook_sweep::<WideHash384>();

    // Specifically verify a 100-byte key is NOT hashed when `B = 128`, whereas 129 bytes IS hashed:
    let k100 = [0x55u8; 100];
    let mut k100_padded128 = [0u8; 128];
    k100_padded128[..100].copy_from_slice(&k100);
    assert_eq!(
        hmac::<WideHash384>(&k100, b"128-byte block test"),
        hmac::<WideHash384>(&k100_padded128, b"128-byte block test")
    );

    // 2. 64-byte block / 60-byte digest (`DenseDigest60`): outer digest `60 >= 56` forces
    //    2-block outer finalization and still matches textbook RFC 2104 across every length!
    assert_eq!(Hmac::<DenseDigest60>::BLOCK_SIZE, 64);
    assert_eq!(Hmac::<DenseDigest60>::DIGEST_SIZE, 60);
    assert_key_normalization_identities::<DenseDigest60>();
    assert_textbook_sweep::<DenseDigest60>();
}

#[cfg(feature = "std")]
#[test]
fn std_io_write_support() {
    use std::io::Write;

    let key = b"std-io-write-hmac-key";
    let payload: Vec<u8> = (0..1000).map(|i| (i & 0xff) as u8).collect();

    let mut wg256 = Hmac::<Sha256>::new(key);
    let mut wg3 = Hmac::<Sha3_256>::new(key);
    let mut wg160 = Hmac::<Ripemd160>::new(key);
    let mut wg384 = Hmac::<WideHash384>::new(key);
    let mut sg256 = SimpleHmac::<Sha256>::new(key);
    let mut sg3 = SimpleHmac::<Sha3_256>::new(key);
    let mut sg160 = SimpleHmac::<Ripemd160>::new(key);

    for chunk in payload.chunks(73) {
        assert_eq!(wg256.write(chunk).unwrap(), chunk.len());
        assert_eq!(wg3.write(chunk).unwrap(), chunk.len());
        wg160.write_all(chunk).unwrap();
        wg384.write_all(chunk).unwrap();
        assert_eq!(sg256.write(chunk).unwrap(), chunk.len());
        sg3.write_all(chunk).unwrap();
        sg160.write_all(chunk).unwrap();
    }
    wg256.flush().unwrap();
    wg3.flush().unwrap();
    wg160.flush().unwrap();
    wg384.flush().unwrap();
    sg256.flush().unwrap();
    sg3.flush().unwrap();
    sg160.flush().unwrap();

    assert_eq!(wg256.finalize(), hmac::<Sha256>(key, &payload));
    assert_eq!(wg3.finalize(), hmac::<Sha3_256>(key, &payload));
    assert_eq!(wg160.finalize(), hmac::<Ripemd160>(key, &payload));
    assert_eq!(wg384.finalize(), hmac::<WideHash384>(key, &payload));
    assert_eq!(sg256.finalize(), hmac::<Sha256>(key, &payload));
    assert_eq!(sg3.finalize(), hmac::<Sha3_256>(key, &payload));
    assert_eq!(sg160.finalize(), hmac::<Ripemd160>(key, &payload));
}

#[cfg(all(feature = "std", feature = "amplify_io"))]
#[test]
fn std_and_amplify_io_write_coexist() {
    use amplify_io::traits::Write as AmpWrite;
    use std::io::Write as StdWrite;

    let key = b"std-and-amplify-io-hmac-key";
    let mut mac = Hmac::<Sha256>::new(key);
    StdWrite::write_all(&mut mac, b"part1-").unwrap();
    assert_eq!(AmpWrite::write(&mut mac, b"part2").unwrap(), 5);
    AmpWrite::flush(&mut mac).unwrap();
    assert_eq!(mac.finalize(), hmac::<Sha256>(key, b"part1-part2"));

    let mut simple = SimpleHmac::<Sha3_256>::new(key);
    StdWrite::write_all(&mut simple, b"part1-").unwrap();
    assert_eq!(AmpWrite::write(&mut simple, b"par").unwrap(), 3);
    AmpWrite::write_all(&mut simple, b"t2").unwrap();
    AmpWrite::flush(&mut simple).unwrap();
    assert_eq!(simple.finalize(), hmac::<Sha3_256>(key, b"part1-part2"));
}

#[test]
#[should_panic(expected = "overflow")]
fn hmac_from_midstate_rejects_byte_count_overflow() {
    let state = Hmac::<Sha3_256>::new(b"k").midstate();
    let aligned_near_max = u64::MAX - (u64::MAX % (Sha3_256::BLOCK_SIZE as u64));
    let _ = Hmac::<Sha3_256>::from_midstate(state, aligned_near_max);
}
