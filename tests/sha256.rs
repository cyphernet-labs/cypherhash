use cypherhash::sha256::{
    BLOCK_SIZE, DIGEST_SIZE, IV, K, MAX_INPUT_LEN, Sha256, compress_block, compress_blocks, sha256,
};

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

/// Literal, unoptimized textbook implementation of NIST FIPS PUB 180-4 §5.1.1 & §6.2.2
/// used as an independent differential oracle.
fn fips_180_4_reference(data: &[u8]) -> [u8; 32] {
    let mut h = IV;
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (dst, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(v);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compile-time evaluation checks (`const fn`), covering 0-block, 1-block, and multi-block inputs.
const EMPTY_CONST: [u8; DIGEST_SIZE] = sha256(b"");
const ABC_CONST: [u8; DIGEST_SIZE] = sha256(b"abc");
const STREAMING_CONST: [u8; DIGEST_SIZE] = Sha256::new()
    .chain_update(b"abcdbcdecdefdefgefghfghighij")
    .chain_update(b"hijkijkljklmklmnlmnomnopnopq")
    .finalize();
const MULTIBLOCK_CONST: [u8; DIGEST_SIZE] = sha256(
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
);

#[test]
fn const_fn_vectors() {
    assert_eq!(
        EMPTY_CONST,
        hex_to_bytes::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        ABC_CONST,
        hex_to_bytes::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        STREAMING_CONST,
        hex_to_bytes::<32>("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
    assert_eq!(
        MULTIBLOCK_CONST,
        hex_to_bytes::<32>("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")
    );
}

/// Verifies `IV` and `K` from first principles (FIPS 180-4 §4.2.2 & §5.3.3)
/// using exact `u128` integer square roots and cube roots of the first 64 prime numbers,
/// proving there are no constant typos or nothing-up-my-sleeve modifications.
#[test]
fn verify_constants_from_primes() {
    let mut primes = [0u32; 64];
    let mut count = 0;
    let mut candidate = 2u32;
    while count < 64 {
        let mut is_prime = true;
        let mut d = 2u32;
        while d * d <= candidate {
            if candidate.is_multiple_of(d) {
                is_prime = false;
                break;
            }
            d += 1;
        }
        if is_prime {
            primes[count] = candidate;
            count += 1;
        }
        candidate += 1;
    }
    assert_eq!(primes[0], 2);
    assert_eq!(primes[7], 19);
    assert_eq!(primes[63], 311);

    // IV[i] = floor(frac(sqrt(prime[i])) * 2^32) = floor(sqrt(prime[i] * 2^64)) mod 2^32
    for i in 0..8 {
        let p = primes[i] as u128;
        let root = (p << 64).isqrt();
        assert_eq!(IV[i], root as u32, "IV[{i}] mismatch for prime {}", primes[i]);
    }

    // K[i] = floor(frac(cbrt(prime[i])) * 2^32) = floor(cbrt(prime[i] * 2^96)) mod 2^32
    for i in 0..64 {
        let target = (primes[i] as u128) << 96;
        let mut lo = 1u128 << 32;
        let mut hi = 8u128 << 32;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if mid * mid * mid <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        assert_eq!(K[i], lo as u32, "K[{i}] mismatch for prime {}", primes[i]);
    }
}

/// Exhaustively verifies the single-bit truth tables (all 8 input combinations) and 32-bit
/// equivalence of the `Ch` and `Maj` algebraic identities used in `compress.rs`.
#[test]
fn verify_boolean_identities() {
    for bits in 0u32..8 {
        let x = bits & 1;
        let y = (bits >> 1) & 1;
        let z = (bits >> 2) & 1;

        let ch_fips = (x & y) ^ ((!x & 1) & z);
        let ch_opt = z ^ (x & (y ^ z));
        assert_eq!(ch_opt, ch_fips);

        let maj_fips = (x & y) ^ (x & z) ^ (y & z);
        let maj_opt = (x & (y | z)) | (y & z);
        assert_eq!(maj_opt, maj_fips);
    }

    let mut s = 0x1234_5678_9abc_def0_u64;
    let mut next_u32 = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as u32
    };
    for _ in 0..10_000 {
        let (x, y, z) = (next_u32(), next_u32(), next_u32());
        assert_eq!(z ^ (x & (y ^ z)), (x & y) ^ (!x & z));
        assert_eq!((x & (y | z)) | (y & z), (x & y) ^ (x & z) ^ (y & z));
    }
}

#[test]
fn nist_fips_180_4_and_cavp_vectors() {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"a",
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456",
            "72fa96f64bf2dd082aafb08cf80ed17f5b3d2c6cd527c4b138b69506f5e5c173",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];

    for &(msg, expected_hex) in vectors {
        let expected = hex_to_bytes::<32>(expected_hex);
        assert_eq!(::sha256::digest(msg), expected_hex);
        assert_eq!(sha256(msg), expected, "one-shot failed for len={}", msg.len());
        assert_eq!(fips_180_4_reference(msg), expected);

        let mut hasher = Sha256::default();
        hasher.update(msg);
        assert_eq!(hasher.bytes_hashed(), msg.len() as u64);
        assert_eq!(hasher.finalize(), expected, "streaming failed for len={}", msg.len());
    }
}

#[test]
fn million_a_nist_vector() {
    let expected = hex_to_bytes::<32>(
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );

    let data = vec![b'a'; 1_000_000];
    assert_eq!(sha256(&data), expected);

    let mut h = Sha256::new();
    for chunk in data.chunks(1000) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), expected);

    let mut h2 = Sha256::new();
    let mut offset = 0;
    let mut step = 1;
    while offset < data.len() {
        let end = (offset + step).min(data.len());
        h2.update(&data[offset..end]);
        offset = end;
        step = (step * 7 + 13) % 257 + 1;
    }
    assert_eq!(h2.finalize(), expected);
}

/// Differential test across every byte length `0..=512` and varied streaming chunk splits
/// against the independent literal FIPS 180-4 reference implementation.
#[test]
fn differential_and_chunk_invariance_sweep() {
    let mut buf = [0u8; 512];
    let mut x = 0x9e37_79b9_u32;
    for b in &mut buf {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }

    for len in 0..=buf.len() {
        let msg = &buf[..len];
        let expected = fips_180_4_reference(msg);
        assert_eq!(expected, hex_to_bytes::<32>(&::sha256::digest(msg)));
        assert_eq!(sha256(msg), expected, "one-shot mismatch at len={len}");

        for chunk_size in [1, 2, 3, 7, 15, 31, 32, 55, 56, 63, 64, 65, 127, 128, 129] {
            let mut h = Sha256::new();
            for part in msg.chunks(chunk_size) {
                h.update(part);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "streaming mismatch at len={len}, chunk_size={chunk_size}"
            );
        }

        let mut reusable = Sha256::new();
        reusable.update(msg);
        assert_eq!(reusable.finalize_reset(), expected);
        assert_eq!(reusable.bytes_hashed(), 0);
        reusable.update(b"abc");
        assert_eq!(reusable.finalize(), ABC_CONST);
    }
}

/// NIST CAVP `SHA256Monte` chained feedback test (`MD_i = SHA256(MD_{i-3} || MD_{i-2} || MD_{i-1})`),
/// exercising 5,000 chained 96-byte (two-block) hashes against the FIPS 180-4 reference oracle.
#[test]
fn nist_cavp_monte_carlo_chain() {
    let mut seed = [0u8; 32];
    for checkpoint in 0..5 {
        let mut md0 = seed;
        let mut md1 = seed;
        let mut md2 = seed;

        let mut ref0 = seed;
        let mut ref1 = seed;
        let mut ref2 = seed;

        for _ in 0..1000 {
            let mut concat = [0u8; 96];
            concat[..32].copy_from_slice(&md0);
            concat[32..64].copy_from_slice(&md1);
            concat[64..96].copy_from_slice(&md2);

            let next = sha256(&concat);
            let next_stream = Sha256::new()
                .chain_update(&md0)
                .chain_update(&md1)
                .chain_update(&md2)
                .finalize();
            assert_eq!(next, next_stream);

            let mut ref_concat = [0u8; 96];
            ref_concat[..32].copy_from_slice(&ref0);
            ref_concat[32..64].copy_from_slice(&ref1);
            ref_concat[64..96].copy_from_slice(&ref2);
            let next_ref = fips_180_4_reference(&ref_concat);

            md0 = md1;
            md1 = md2;
            md2 = next;

            ref0 = ref1;
            ref1 = ref2;
            ref2 = next_ref;
        }

        assert_eq!(md2, ref2, "Monte Carlo mismatch at checkpoint {checkpoint}");
        seed = md2;
    }
}

#[test]
fn midstate_and_block_compression() {
    let mut msg = [0u8; 200];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37);
    }

    let mut prefix = Sha256::new();
    prefix.update(&msg[..128]);
    let mid = prefix.midstate();
    assert_eq!(prefix.bytes_hashed(), 128);

    let mut resumed = Sha256::from_midstate(mid, 128);
    resumed.update(&msg[128..]);
    assert_eq!(resumed.finalize(), sha256(&msg));

    let mut raw_blocks = IV;
    let (blocks, _) = msg[..128].as_chunks::<BLOCK_SIZE>();
    compress_blocks(&mut raw_blocks, blocks);
    assert_eq!(raw_blocks, mid);

    let mut raw_single = IV;
    compress_block(&mut raw_single, &blocks[0]);
    compress_block(&mut raw_single, &blocks[1]);
    assert_eq!(raw_single, mid);
}

#[test]
#[should_panic(expected = "multiple of 64")]
fn from_midstate_rejects_unaligned_byte_count() {
    let _ = Sha256::from_midstate(IV, 65);
}

#[test]
#[should_panic(expected = "2^64-1 bit limit")]
fn from_midstate_rejects_excess_byte_count() {
    let _ = Sha256::from_midstate(IV, (MAX_INPUT_LEN + 1) & !63);
}

#[test]
#[should_panic(expected = "maximum length")]
fn update_rejects_overflow_past_fips_limit() {
    let aligned_near_max = MAX_INPUT_LEN & !63;
    let mut h = Sha256::from_midstate(IV, aligned_near_max);
    let extra = [0u8; 64];
    h.update(&extra);
}

#[cfg(feature = "std")]
#[test]
fn std_io_write_integration() {
    use std::io::Write;

    let mut hasher = Sha256::new();
    hasher.write_all(b"abcdbcdecdefdefgefghfghighij").unwrap();
    hasher.write_all(b"hijkijkljklmklmnlmnomnopnopq").unwrap();
    hasher.flush().unwrap();
    assert_eq!(hasher.finalize(), STREAMING_CONST);
}

#[cfg(all(feature = "std", feature = "amplify_io"))]
#[test]
fn std_and_amplify_io_write_coexist() {
    use amplify_io::traits::Write as AmpWrite;
    use std::io::Write as StdWrite;

    let mut hasher = Sha256::new();
    StdWrite::write_all(&mut hasher, b"abcdbcdecdefdefgefghfghighij").unwrap();
    AmpWrite::write_all(&mut hasher, b"hijkijkljklmklmnlmnomnopnopq").unwrap();
    AmpWrite::flush(&mut hasher).unwrap();
    assert_eq!(hasher.finalize(), STREAMING_CONST);
}
