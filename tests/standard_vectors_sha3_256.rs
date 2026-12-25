//! Authoritative standard test vectors for `SHA3-256` and `HMAC-SHA3-256`:
//! - FIPS 202 §3.2.5 / Keccak Table 1 round constants (`KECCAK_RC`) verified against both
//!   published hex values and an independent polynomial LFSR derivation
//! - Independent textbook FIPS 202 §3.2 / §6.1 (`Keccak-p[1600, 24]`) reference oracle
//! - FIPS 202 / NIST example values (`""`, `"abc"`, 448-bit, 896-bit, 1600-bit, 135/136-byte
//!   rate boundaries, and 1,000,000 `'a'` bytes)
//! - All 137 NIST CAVP `SHA3_256ShortMsg.rsp` vectors (`0..=1088` bits)
//! - All 100 NIST CAVP `SHA3_256LongMsg.rsp` vectors (`2184..=110688` bits)
//! - All 100 NIST CAVP `SHA3_256Monte.rsp` checkpoints (`100,000` chained evaluations)
//! - All 4 official NIST CSRC `HMAC_SHA3-256.pdf` samples (`K < B`, `K == B`, `K > B`, truncated)
//! - All 975 official NIST ACVP `HMAC-SHA3-256` v1.0 vectors (`tests/vectors/HMAC_SHA3_256_acvp.json`)
//! - All 174 official C2SP Project Wycheproof `HMACSHA3-256` valid & adversarial vectors
//!   (`tests/vectors/hmac_sha3_256_wycheproof.json`)

use cypherhash::Digest;
use cypherhash::hmac::{
    Hmac, HmacSha3_256, SimpleHmac, hmac_sha3_256, verify_hmac_sha3_256,
    verify_hmac_sha3_256_truncated,
};
use cypherhash::sha3_256::{BLOCK_SIZE, DIGEST_SIZE, KECCAK_RC, Sha3_256, keccak_f1600, sha3_256};

const FIPS202_RC_TABLE: [u64; 24] = [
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

const FIPS202_ROT_OFFSETS: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn hex_to_vec(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let (pairs, rem) = clean.as_chunks::<2>();
    assert!(rem.is_empty(), "odd hex length: {}", clean.len());
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_ch, lo_ch] in pairs {
        let hi = (hi_ch as char).to_digit(16).expect("valid hex") as u8;
        let lo = (lo_ch as char).to_digit(16).expect("valid hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_to_digest(hex: &str) -> [u8; DIGEST_SIZE] {
    hex_to_vec(hex)
        .try_into()
        .expect("32-byte SHA3-256 digest")
}

/// Independent textbook FIPS 202 §3.3 `Keccak-p[1600, 24]` over a 5x5 lane matrix.
fn fips202_keccak_f1600_ref(state: &mut [u64; 25]) {
    let mut a = [[0u64; 5]; 5];
    for x in 0..5 {
        for y in 0..5 {
            a[x][y] = state[x + 5 * y];
        }
    }

    for &rc in &FIPS202_RC_TABLE {
        // θ (theta)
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

        // ρ (rho) and π (pi)
        let mut b = [[0u64; 5]; 5];
        for x in 0..5 {
            for y in 0..5 {
                b[y][(2 * x + 3 * y) % 5] = a[x][y].rotate_left(FIPS202_ROT_OFFSETS[x][y]);
            }
        }

        // χ (chi)
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] = b[x][y] ^ ((!b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]);
            }
        }

        // ι (iota)
        a[0][0] ^= rc;
    }

    for x in 0..5 {
        for y in 0..5 {
            state[x + 5 * y] = a[x][y];
        }
    }
}

/// Independent textbook FIPS 202 §4 & §6.1 `SHA3-256` with explicit domain-separation suffix.
fn fips202_keccak_sponge_ref(data: &[u8], domain_suffix: u8) -> [u8; DIGEST_SIZE] {
    let mut padded = data.to_vec();
    padded.push(domain_suffix);
    while !padded.len().is_multiple_of(BLOCK_SIZE) {
        padded.push(0x00);
    }
    *padded.last_mut().unwrap() ^= 0x80;

    let mut state = [0u64; 25];
    for block in padded.as_chunks::<BLOCK_SIZE>().0 {
        for (lane, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            state[lane] ^= u64::from_le_bytes(*chunk);
        }
        fips202_keccak_f1600_ref(&mut state);
    }

    let mut out = [0u8; DIGEST_SIZE];
    for (i, word) in state[..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn fips202_sha3_256_ref(data: &[u8]) -> [u8; DIGEST_SIZE] {
    fips202_keccak_sponge_ref(data, 0x06)
}

fn assert_standard_vector(label: &str, msg: &[u8], expected_hex: &str) {
    let expected = hex_to_digest(expected_hex);

    assert_eq!(
        fips202_sha3_256_ref(msg),
        expected,
        "[{label}] textbook FIPS 202 reference disagreed (len={})",
        msg.len()
    );
    assert_eq!(
        sha3_256(msg),
        expected,
        "[{label}] one-shot sha3_256 mismatch (len={})",
        msg.len()
    );
    assert_eq!(
        Sha3_256::digest(msg),
        expected,
        "[{label}] Sha3_256::digest mismatch (len={})",
        msg.len()
    );
    assert_eq!(
        <Sha3_256 as Digest>::digest(msg),
        expected,
        "[{label}] Digest::digest mismatch (len={})",
        msg.len()
    );

    let mut single = Sha3_256::new();
    single.update(msg);
    assert_eq!(single.bytes_hashed(), msg.len() as u64);
    assert_eq!(
        single.finalize_reset(),
        expected,
        "[{label}] streaming finalize_reset mismatch (len={})",
        msg.len()
    );
    assert_eq!(single.bytes_hashed(), 0);

    for chunk_size in [1usize, 7, 31, 64, 135, 136, 137, 271, 272, 273] {
        let mut chunked = Sha3_256::default();
        for part in msg.chunks(chunk_size) {
            chunked.update(part);
        }
        assert_eq!(
            chunked.finalize(),
            expected,
            "[{label}] chunked streaming mismatch (len={}, chunk_size={chunk_size})",
            msg.len()
        );
    }
}

macro_rules! standard_vector_tests {
    ($( $fn_name:ident : ($label:expr, $msg:expr, $expected_hex:expr) ),+ $(,)?) => {
        $(
            #[test]
            fn $fn_name() {
                let msg_ref: &[u8] = $msg;
                assert_standard_vector($label, msg_ref, $expected_hex);
            }
        )+
    };
}

// ============================================================================
// 1. First-Principles FIPS 202 Constants & Keccak-f[1600] Verification
// ============================================================================

#[test]
fn verify_keccak_rc_against_fips202_table_and_lfsr() {
    assert_eq!(KECCAK_RC, FIPS202_RC_TABLE);

    // Independent FIPS 202 Algorithm 5 `rc(t)` over GF(2) mod x^8 + x^6 + x^5 + x^4 + 1.
    let rc_bit = |t: usize| -> u64 {
        let period = t % 255;
        if period == 0 {
            return 1;
        }
        let mut r: u16 = 0x80;
        for _ in 0..period {
            let bit0 = r & 1;
            r >>= 1;
            if bit0 != 0 {
                r ^= 0x8e; // bits {0, 4, 5, 6} reversed in 8-bit shift representation
            }
        }
        ((r >> 7) & 1) as u64
    };

    for (ir, &actual_rc) in KECCAK_RC.iter().enumerate() {
        let mut expected = 0u64;
        for j in 0..=6 {
            expected |= rc_bit(j + 7 * ir) << ((1u32 << j) - 1);
        }
        assert_eq!(actual_rc, expected, "KECCAK_RC[{ir}] mismatch");
    }
}

#[test]
fn verify_keccak_f1600_and_domain_separation_vs_original_keccak256() {
    // 1. All-zero state permutation matches textbook matrix implementation.
    let mut actual_zero = [0u64; 25];
    let mut expected_zero = [0u64; 25];
    keccak_f1600(&mut actual_zero);
    fips202_keccak_f1600_ref(&mut expected_zero);
    assert_eq!(actual_zero, expected_zero);

    // 2. Iterated permutation on non-trivial state matches textbook reference.
    let mut actual_iter: [u64; 25] =
        core::array::from_fn(|i| 0x0123_4567_89ab_cdef_u64.wrapping_mul((i as u64) + 1));
    let mut expected_iter = actual_iter;
    for _ in 0..10 {
        keccak_f1600(&mut actual_iter);
        fips202_keccak_f1600_ref(&mut expected_iter);
        assert_eq!(actual_iter, expected_iter);
    }

    // 3. Single-bit states verify every lane index & rotation offset.
    for lane in 0..25 {
        for bit in [0u32, 1, 31, 32, 63] {
            let mut s1 = [0u64; 25];
            s1[lane] = 1u64 << bit;
            let mut s2 = s1;
            keccak_f1600(&mut s1);
            fips202_keccak_f1600_ref(&mut s2);
            assert_eq!(s1, s2, "lane={lane} bit={bit}");
        }
    }

    // 4. Confirm FIPS 202 SHA3-256 (0x06 suffix) is distinct from pre-FIPS Keccak-256 (0x01 suffix).
    let keccak256_empty = fips202_keccak_sponge_ref(b"", 0x01);
    assert_eq!(
        keccak256_empty,
        hex_to_digest("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    );
    assert_ne!(sha3_256(b""), keccak256_empty);
}

// ============================================================================
// 2. Named NIST FIPS 202 SHA3-256 Standard Vectors
// ============================================================================

standard_vector_tests! {
    sha3_vec_empty: (
        "FIPS 202 empty string",
        b"",
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    ),
    sha3_vec_abc: (
        "FIPS 202 'abc'",
        b"abc",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    ),
    sha3_vec_448bit: (
        "FIPS 202 448-bit 'abcd...nopq'",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
    ),
    sha3_vec_896bit: (
        "FIPS 202 896-bit 'abcd...rstu'",
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18"
    ),
    sha3_vec_1600bit_0xa3: (
        "FIPS 202 1600-bit (200 x 0xa3)",
        &[0xa3u8; 200],
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
    ),
    sha3_vec_rate_minus_1_a: (
        "135 x 'a' (RATE - 1 single-byte pad 0x86)",
        &[b'a'; 135],
        "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9"
    ),
    sha3_vec_exact_rate_a: (
        "136 x 'a' (exact RATE + full pad block)",
        &[b'a'; 136],
        "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1"
    ),
}

#[test]
fn nist_fips202_million_a_vector() {
    let expected =
        hex_to_digest("5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1");
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(sha3_256(&million_a), expected);

    let mut fixed = Sha3_256::new();
    for chunk in million_a.chunks(1000) {
        fixed.update(chunk);
    }
    assert_eq!(fixed.bytes_hashed(), 1_000_000);
    assert_eq!(fixed.finalize(), expected);

    let mut irregular = Sha3_256::new();
    let mut offset = 0usize;
    let mut step = 1usize;
    while offset < million_a.len() {
        let end = (offset + step).min(million_a.len());
        irregular.update(&million_a[offset..end]);
        offset = end;
        step = (step * 7 + 13) % 277 + 1;
    }
    assert_eq!(irregular.finalize(), expected);
}

// ============================================================================
// 3. Official NIST CAVP SHA3-256 `.rsp` Suites (ShortMsg, LongMsg, Monte)
// ============================================================================

struct CavpMsgVector {
    bit_len: usize,
    msg: Vec<u8>,
    md_hex: String,
}

fn parse_nist_cavp_msg_rsp(rsp: &str) -> Vec<CavpMsgVector> {
    let mut vectors = Vec::new();
    let mut cur_len: Option<usize> = None;
    let mut cur_msg: Option<String> = None;

    for raw_line in rsp.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Len =") {
            cur_len = Some(rest.trim().parse().expect("valid Len"));
        } else if let Some(rest) = line.strip_prefix("Msg =") {
            cur_msg = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("MD =") {
            let bit_len = cur_len.take().expect("Len before MD");
            assert_eq!(bit_len % 8, 0, "byte-oriented vector must be multiple of 8 bits");
            let byte_len = bit_len / 8;
            let raw_hex = cur_msg.take().expect("Msg before MD");
            let msg = if byte_len == 0 {
                Vec::new()
            } else {
                let decoded = hex_to_vec(&raw_hex);
                assert_eq!(decoded.len(), byte_len, "decoded Msg length must match Len/8");
                decoded
            };
            vectors.push(CavpMsgVector {
                bit_len,
                msg,
                md_hex: rest.trim().to_owned(),
            });
        }
    }
    vectors
}

#[test]
fn nist_cavp_sha3_256_short_msg_all_137_vectors() {
    let rsp = include_str!("vectors/SHA3_256ShortMsg.rsp");
    let vectors = parse_nist_cavp_msg_rsp(rsp);
    assert_eq!(
        vectors.len(),
        137,
        "NIST SHA3_256ShortMsg.rsp must have 137 vectors (0..=1088 bits)"
    );

    for (idx, v) in vectors.iter().enumerate() {
        assert_eq!(v.bit_len, idx * 8);
        assert_standard_vector(&format!("NIST SHA3-256 ShortMsg Len={}", v.bit_len), &v.msg, &v.md_hex);
    }
}

#[test]
fn nist_cavp_sha3_256_long_msg_all_100_vectors() {
    let rsp = include_str!("vectors/SHA3_256LongMsg.rsp");
    let vectors = parse_nist_cavp_msg_rsp(rsp);
    assert_eq!(
        vectors.len(),
        100,
        "NIST SHA3_256LongMsg.rsp must have 100 vectors"
    );

    for v in &vectors {
        let expected = hex_to_digest(&v.md_hex);
        assert_eq!(
            sha3_256(&v.msg),
            expected,
            "SHA3-256 LongMsg one-shot failed at Len={}",
            v.bit_len
        );

        for step in [13usize, 64, 135, 136, 137, 513] {
            let mut h = Sha3_256::new();
            for part in v.msg.chunks(step) {
                h.update(part);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "SHA3-256 LongMsg streaming failed at Len={}, step={step}",
                v.bit_len
            );
        }

        let aligned_prefix = ((v.msg.len() / 2) / BLOCK_SIZE) * BLOCK_SIZE;
        if aligned_prefix > 0 {
            let mut prefix = Sha3_256::new();
            prefix.update(&v.msg[..aligned_prefix]);
            let resumed = Sha3_256::from_midstate(prefix.midstate(), aligned_prefix as u64)
                .chain_update(&v.msg[aligned_prefix..])
                .finalize();
            assert_eq!(
                resumed, expected,
                "SHA3-256 LongMsg midstate resume failed at Len={}, prefix={aligned_prefix}",
                v.bit_len
            );
        }
    }
}

#[test]
fn nist_cavp_sha3_256_monte_carlo_all_100_checkpoints() {
    let rsp = include_str!("vectors/SHA3_256Monte.rsp");
    let mut seed: Option<[u8; DIGEST_SIZE]> = None;
    let mut checkpoints: Vec<(usize, [u8; DIGEST_SIZE])> = Vec::new();
    let mut cur_count: Option<usize> = None;

    for raw_line in rsp.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Seed =") {
            seed = Some(hex_to_digest(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("COUNT =") {
            cur_count = Some(rest.trim().parse().expect("valid COUNT"));
        } else if let Some(rest) = line.strip_prefix("MD =") {
            let count = cur_count.take().expect("COUNT before MD");
            checkpoints.push((count, hex_to_digest(rest.trim())));
        }
    }

    assert_eq!(
        checkpoints.len(),
        100,
        "NIST SHA3_256Monte.rsp must contain 100 checkpoints"
    );

    let mut md = seed.expect("Seed present in SHA3_256Monte.rsp");
    let mut reusable = Sha3_256::new();

    for (expected_idx, &(count, expected_md)) in checkpoints.iter().enumerate() {
        assert_eq!(count, expected_idx);
        for inner in 0..1000 {
            let next = sha3_256(&md);
            if inner == 0 || inner == 999 {
                reusable.update(&md[..11]);
                reusable.update(&md[11..]);
                assert_eq!(reusable.finalize_reset(), next);
            }
            md = next;
        }
        assert_eq!(md, expected_md, "NIST SHA3_256Monte mismatch at COUNT = {count}");
    }
}

// ============================================================================
// 4. Official NIST CSRC `HMAC_SHA3-256.pdf` Samples #1..#4
// ============================================================================

#[test]
fn nist_csrc_hmac_sha3_256_all_4_samples() {
    let seq_key = |len: usize| -> Vec<u8> { (0..len).map(|i| i as u8).collect() };

    struct NistHmacSample<'a> {
        label: &'a str,
        key_len: usize,
        msg: &'a [u8],
        inner_hex: &'a str,
        full_mac_hex: &'a str,
        tag_len: usize,
    }

    let samples = [
        NistHmacSample {
            label: "Sample #1 (keylen < blocklen)",
            key_len: 32,
            msg: b"Sample message for keylen<blocklen",
            inner_hex: "b3c64b437d825ea22b35250c50a167bd2cd417749aceb677f7ab5c9fd2c518c0",
            full_mac_hex: "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205",
            tag_len: 32,
        },
        NistHmacSample {
            label: "Sample #2 (keylen == blocklen)",
            key_len: 136,
            msg: b"Sample message for keylen=blocklen",
            inner_hex: "c65e39b4d2d01cf5f8a0aab6aa34e303c76e30c90dcb7b813f5917d3319355e8",
            full_mac_hex: "68b94e2e538a9be4103bebb5aa016d47961d4d1aa906061313b557f8af2c3faa",
            tag_len: 32,
        },
        NistHmacSample {
            label: "Sample #3 (keylen > blocklen)",
            key_len: 168,
            msg: b"Sample message for keylen>blocklen",
            inner_hex: "f962fde017872be1a74e6e61e3fee1ea06fff6f794d53c32defd87c6e413f508",
            full_mac_hex: "9bcf2c238e235c3ce88404e813bd2f3a97185ac6f238c63d6229a00b07974258",
            tag_len: 32,
        },
        NistHmacSample {
            label: "Sample #4 (keylen < blocklen, truncated 16B tag)",
            key_len: 32,
            msg: b"Sample message for keylen<blocklen, with truncated tag",
            inner_hex: "2de533db67c30604818ff798a3c6de8f868633daf55c1614477c9ad112ef76db",
            full_mac_hex: "c8dc7148d8c1423aa549105dafdf9cad2941471b5c62207088e56ccf2dd80545",
            tag_len: 16,
        },
    ];

    // Sample #3 pre-hashed key K0[0..32] == SHA3-256(key_168)
    assert_eq!(
        sha3_256(&seq_key(168)),
        hex_to_digest("369a33badfa618d58d16aaddeaff98d66b30a70c2deee42fc809b9721dc1c524")
    );

    for s in &samples {
        let NistHmacSample {
            label,
            key_len,
            msg,
            inner_hex,
            full_mac_hex,
            tag_len,
        } = *s;
        let key = seq_key(key_len);
        let expected_inner = hex_to_digest(inner_hex);
        let expected_mac = hex_to_digest(full_mac_hex);

        // Verify intermediate inner hash H((K0 ^ ipad) || msg) from the NIST PDF.
        let mut k0 = [0u8; BLOCK_SIZE];
        if key.len() <= BLOCK_SIZE {
            k0[..key.len()].copy_from_slice(&key);
        } else {
            k0[..DIGEST_SIZE].copy_from_slice(&sha3_256(&key));
        }
        let ipad = k0.map(|b| b ^ 0x36);
        let inner = Sha3_256::new()
            .chain_update(&ipad)
            .chain_update(msg)
            .finalize();
        assert_eq!(inner, expected_inner, "{label} inner hash mismatch");

        let tag = hmac_sha3_256(&key, msg);
        assert_eq!(tag, expected_mac, "{label} HmacSha3_256 mismatch");
        assert_eq!(
            SimpleHmac::<Sha3_256>::mac(&key, msg),
            expected_mac,
            "{label} SimpleHmac mismatch"
        );
        assert!(verify_hmac_sha3_256(&key, msg, &expected_mac));
        assert!(verify_hmac_sha3_256_truncated(
            &key,
            msg,
            &expected_mac[..tag_len]
        ));

        let mut streaming = HmacSha3_256::new(&key);
        for chunk in msg.chunks(11) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize(), expected_mac, "{label} streaming mismatch");
    }
}

// ============================================================================
// 5. Official NIST ACVP `HMAC-SHA3-256` v1.0 (all 975 vectors, 13 groups)
// ============================================================================

struct AcvpHmacCase {
    tc_id: usize,
    key_bytes: usize,
    msg_bytes: usize,
    mac_bytes: usize,
    key: Vec<u8>,
    msg: Vec<u8>,
    mac: Vec<u8>,
}

fn parse_acvp_hmac_json(src: &str) -> Vec<AcvpHmacCase> {
    let mut out = Vec::new();
    let mut key_bits: usize = 0;
    let mut msg_bits: usize = 0;
    let mut mac_bits: usize = 0;
    let mut tc_id: Option<usize> = None;
    let mut key: Option<Vec<u8>> = None;
    let mut msg: Option<Vec<u8>> = None;

    for raw in src.lines() {
        let line = raw.trim().trim_end_matches(',');
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let k = raw_k.trim().trim_matches('"');
        let v = raw_v.trim().trim_matches('"');
        match k {
            "keyLen" => key_bits = v.parse().unwrap(),
            "msgLen" => msg_bits = v.parse().unwrap(),
            "macLen" => mac_bits = v.parse().unwrap(),
            "tcId" => tc_id = Some(v.parse().unwrap()),
            "key" => key = Some(hex_to_vec(v)),
            "msg" => msg = Some(hex_to_vec(v)),
            "mac" => out.push(AcvpHmacCase {
                tc_id: tc_id.take().unwrap(),
                key_bytes: key_bits / 8,
                msg_bytes: msg_bits / 8,
                mac_bytes: mac_bits / 8,
                key: key.take().unwrap(),
                msg: msg.take().unwrap(),
                mac: hex_to_vec(v),
            }),
            _ => {}
        }
    }
    out
}

#[test]
fn nist_acvp_hmac_sha3_256_all_975_vectors() {
    let cases = parse_acvp_hmac_json(include_str!("vectors/HMAC_SHA3_256_acvp.json"));
    assert_eq!(cases.len(), 975, "expected all 975 NIST ACVP HMAC-SHA3-256 vectors");

    let mut short_keys = 0usize;
    let mut exact_block_keys = 0usize;
    let mut long_keys = 0usize;

    for c in &cases {
        assert_eq!(c.key.len(), c.key_bytes);
        assert_eq!(c.msg.len(), c.msg_bytes);
        assert_eq!(c.mac.len(), c.mac_bytes);

        match c.key_bytes.cmp(&BLOCK_SIZE) {
            core::cmp::Ordering::Less => short_keys += 1,
            core::cmp::Ordering::Equal => exact_block_keys += 1,
            core::cmp::Ordering::Greater => long_keys += 1,
        }

        let tag = hmac_sha3_256(&c.key, &c.msg);
        assert_eq!(
            &tag[..c.mac_bytes],
            c.mac.as_slice(),
            "ACVP tcId={} (key={}) mismatch",
            c.tc_id,
            c.key_bytes
        );
        assert!(verify_hmac_sha3_256_truncated(&c.key, &c.msg, &c.mac));
        assert_eq!(
            SimpleHmac::<Sha3_256>::mac(&c.key, &c.msg),
            tag,
            "SimpleHmac ACVP tcId={} mismatch",
            c.tc_id
        );

        let mut streaming = Hmac::<Sha3_256>::new(&c.key);
        streaming.update(&c.msg[..5]);
        streaming.update(&c.msg[5..]);
        assert!(streaming.verify_truncated(&c.mac));
    }

    assert!(short_keys > 0 && exact_block_keys > 0 && long_keys > 0);
}

// ============================================================================
// 6. Official C2SP Project Wycheproof `hmac_sha3_256_wycheproof.json` (174 vectors)
// ============================================================================

struct WycheproofCase {
    tc_id: usize,
    tag_bytes: usize,
    key: Vec<u8>,
    msg: Vec<u8>,
    tag: Vec<u8>,
    valid: bool,
}

fn parse_wycheproof_hmac_json(src: &str) -> Vec<WycheproofCase> {
    let mut out = Vec::new();
    let mut current_tag_bits: usize = 0;
    let mut tc_id: Option<usize> = None;
    let mut key: Option<Vec<u8>> = None;
    let mut msg: Option<Vec<u8>> = None;
    let mut tag: Option<Vec<u8>> = None;

    for raw in src.lines() {
        let line = raw.trim().trim_end_matches(',');
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let k = raw_k.trim().trim_matches('"');
        let v = raw_v.trim().trim_matches('"');
        match k {
            "tagSize" => current_tag_bits = v.parse().unwrap(),
            "tcId" => tc_id = Some(v.parse().unwrap()),
            "key" => key = Some(hex_to_vec(v)),
            "msg" => msg = Some(hex_to_vec(v)),
            "tag" => tag = Some(hex_to_vec(v)),
            "result" => {
                let valid = match v {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!("unexpected Wycheproof result: {other}"),
                };
                out.push(WycheproofCase {
                    tc_id: tc_id.take().unwrap(),
                    tag_bytes: current_tag_bits / 8,
                    key: key.take().unwrap(),
                    msg: msg.take().unwrap(),
                    tag: tag.take().unwrap(),
                    valid,
                });
            }
            _ => {}
        }
    }
    out
}

#[test]
fn wycheproof_hmac_sha3_256_all_174_vectors() {
    let cases = parse_wycheproof_hmac_json(include_str!("vectors/hmac_sha3_256_wycheproof.json"));
    assert_eq!(cases.len(), 174);

    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for c in &cases {
        let hmac_verdict = if c.tag.len() != c.tag_bytes {
            false
        } else if c.tag_bytes == DIGEST_SIZE {
            HmacSha3_256::new(&c.key)
                .chain_update(&c.msg)
                .verify_slice(&c.tag)
        } else {
            HmacSha3_256::new(&c.key)
                .chain_update(&c.msg)
                .verify_truncated(&c.tag)
        };

        let simple_verdict = if c.tag.len() != c.tag_bytes {
            false
        } else if c.tag_bytes == DIGEST_SIZE {
            SimpleHmac::<Sha3_256>::new(&c.key)
                .chain_update(&c.msg)
                .verify_slice(&c.tag)
        } else {
            SimpleHmac::<Sha3_256>::new(&c.key)
                .chain_update(&c.msg)
                .verify_truncated(&c.tag)
        };

        assert_eq!(
            hmac_verdict, c.valid,
            "Wycheproof HMAC-SHA3-256 tcId={} expected valid={} got {}",
            c.tc_id, c.valid, hmac_verdict
        );
        assert_eq!(
            simple_verdict, c.valid,
            "Wycheproof SimpleHmac<Sha3_256> tcId={} expected valid={} got {}",
            c.tc_id, c.valid, simple_verdict
        );

        if c.valid {
            valid_count += 1;
        } else {
            invalid_count += 1;
        }
    }

    assert_eq!(valid_count, 66);
    assert_eq!(invalid_count, 108);
}
