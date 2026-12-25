use cypherhash::ripemd160::{
    BLOCK_SIZE, DIGEST_SIZE, IV, KL, KR, MAX_INPUT_LEN, RL, RR, Ripemd160, SL, SR, compress_block,
    compress_blocks, ripemd160,
};
use cypherhash::sha256::sha256;
use ripemd::Digest as _;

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

fn external_ripemd160(data: &[u8]) -> [u8; DIGEST_SIZE] {
    ::ripemd::Ripemd160::digest(data).into()
}

/// Literal, unoptimized textbook implementation of Dobbertin, Bosselaers, and Preneel
/// (AB-9601 / ISO/IEC 10118-3) used as an independent differential oracle.
fn ab9601_reference(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut h = IV;
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let f = |j: usize, x: u32, y: u32, z: u32| -> u32 {
        match j / 16 {
            0 => x ^ y ^ z,
            1 => (x & y) | (!x & z),
            2 => (x | !y) ^ z,
            3 => (x & z) | (y & !z),
            4 => x ^ (y | !z),
            _ => unreachable!(),
        }
    };

    for chunk in padded.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }

        let [mut al, mut bl, mut cl, mut dl, mut el] = h;
        let [mut ar, mut br, mut cr, mut dr, mut er] = h;

        for j in 0..80 {
            let tl = al
                .wrapping_add(f(j, bl, cl, dl))
                .wrapping_add(x[RL[j] as usize])
                .wrapping_add(KL[j / 16])
                .rotate_left(SL[j] as u32)
                .wrapping_add(el);
            al = el;
            el = dl;
            dl = cl.rotate_left(10);
            cl = bl;
            bl = tl;

            let tr = ar
                .wrapping_add(f(79 - j, br, cr, dr))
                .wrapping_add(x[RR[j] as usize])
                .wrapping_add(KR[j / 16])
                .rotate_left(SR[j] as u32)
                .wrapping_add(er);
            ar = er;
            er = dr;
            dr = cr.rotate_left(10);
            cr = br;
            br = tr;
        }

        let t = h[1].wrapping_add(cl).wrapping_add(dr);
        h[1] = h[2].wrapping_add(dl).wrapping_add(er);
        h[2] = h[3].wrapping_add(el).wrapping_add(ar);
        h[3] = h[4].wrapping_add(al).wrapping_add(br);
        h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
        h[0] = t;
    }

    let mut out = [0u8; DIGEST_SIZE];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Compile-time evaluation checks (`const fn`), covering 0-block, 1-block, streaming,
/// multi-block inputs, and Bitcoin `HASH160 = RIPEMD160(SHA256(m))`.
const EMPTY_CONST: [u8; DIGEST_SIZE] = ripemd160(b"");
const ABC_CONST: [u8; DIGEST_SIZE] = ripemd160(b"abc");
const STREAMING_CONST: [u8; DIGEST_SIZE] = Ripemd160::new()
    .chain_update(b"abcdbcdecdefdefgefghfghighij")
    .chain_update(b"hijkijkljklmklmnlmnomnopnopq")
    .finalize();
const MULTIBLOCK_CONST: [u8; DIGEST_SIZE] = ripemd160(
    b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
);
const HASH160_ABC_CONST: [u8; DIGEST_SIZE] = ripemd160(&sha256(b"abc"));

#[test]
fn const_fn_vectors() {
    assert_eq!(
        EMPTY_CONST,
        hex_to_bytes::<20>("9c1185a5c5e9fc54612808977ee8f548b2258d31")
    );
    assert_eq!(
        ABC_CONST,
        hex_to_bytes::<20>("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
    );
    assert_eq!(
        STREAMING_CONST,
        hex_to_bytes::<20>("12a053384a9c0c88e405a06c27dcf49ada62eb2b")
    );
    assert_eq!(
        MULTIBLOCK_CONST,
        hex_to_bytes::<20>("9b752e45573d4b39f4dbd3323cab82bf63326bfb")
    );
    assert_eq!(
        HASH160_ABC_CONST,
        hex_to_bytes::<20>("bb1be98c142444d7a56aa3981c3942a978e4dc33")
    );
}

/// Verifies `IV`, `KL`, `KR`, `RL`, `RR`, `SL`, and `SR` from first principles (AB-9601 §3):
/// - `IV` follows the standard MD4/SHA-1 ascending/descending nibble progression.
/// - `KL[1..5] = floor(2^30 * sqrt(p))` and `KR[0..4] = floor(2^30 * cbrt(p))` for `p in [2, 3, 5, 7]`.
/// - `RL` and `RR` are generated from `rho` and `pi(i) = (9 * i + 5) mod 16`.
/// - `SR` assigns the exact same per-round rotation to each message word `X[w]` as `SL`.
#[test]
fn verify_constants_and_schedules_from_first_principles() {
    let mut iv_le_bytes = [0u8; 20];
    for (i, w) in IV.iter().enumerate() {
        iv_le_bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    assert_eq!(
        iv_le_bytes,
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
            0xf0, 0xe1, 0xd2, 0xc3,
        ]
    );

    let primes = [2u128, 3, 5, 7];
    assert_eq!(KL[0], 0);
    assert_eq!(KR[4], 0);

    for (idx, &p) in primes.iter().enumerate() {
        // floor(2^30 * sqrt(p)) = floor(sqrt(p * 2^60))
        let sqrt_scaled = (p << 60).isqrt() as u32;
        assert_eq!(KL[idx + 1], sqrt_scaled, "KL[{}] mismatch for prime {p}", idx + 1);

        // floor(2^30 * cbrt(p)) = floor(cbrt(p * 2^90))
        let target = p << 90;
        let mut lo = 1u128 << 30;
        let mut hi = 2u128 << 30;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if mid * mid * mid <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        assert_eq!(KR[idx], lo as u32, "KR[{idx}] mismatch for prime {p}");
    }

    // AB-9601 §3 permutations: rho and pi(i) = (9*i + 5) mod 16
    let rho: [u8; 16] = [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8];
    let mut cur_l = [0u8; 16];
    let mut cur_r = [0u8; 16];
    for i in 0..16 {
        cur_l[i] = i as u8;
        cur_r[i] = ((9 * i + 5) % 16) as u8;
    }

    for round in 0..5 {
        let base = round * 16;
        assert_eq!(&RL[base..base + 16], &cur_l, "RL mismatch in round {round}");
        assert_eq!(&RR[base..base + 16], &cur_r, "RR mismatch in round {round}");

        // Each round permutes all 16 message words bijectively, and Left/Right share the same
        // per-word shift mapping in every round.
        let mut shift_by_word = [0u8; 16];
        for step in 0..16 {
            let w_l = RL[base + step] as usize;
            let s_l = SL[base + step];
            assert!((5..=15).contains(&s_l), "SL out of range [5, 15]: {s_l}");
            shift_by_word[w_l] = s_l;
        }
        for step in 0..16 {
            let w_r = RR[base + step] as usize;
            assert_eq!(
                SR[base + step],
                shift_by_word[w_r],
                "SR mismatch at round {round}, step {step}"
            );
        }

        let mut next_l = [0u8; 16];
        let mut next_r = [0u8; 16];
        for i in 0..16 {
            next_l[i] = rho[cur_l[i] as usize];
            next_r[i] = rho[cur_r[i] as usize];
        }
        cur_l = next_l;
        cur_r = next_r;
    }
}

/// Exhaustively verifies single-bit truth tables (all 8 input combinations) and 10,000 random
/// 32-bit triples for the five Boolean round functions `f_1..f_5` in `compress.rs`.
#[test]
fn verify_boolean_identities() {
    for bits in 0u32..8 {
        let x = bits & 1;
        let y = (bits >> 1) & 1;
        let z = (bits >> 2) & 1;

        assert_eq!(x ^ (y ^ z), x ^ y ^ z);
        assert_eq!(z ^ (x & (y ^ z)), (x & y) | ((!x & 1) & z));
        assert_eq!(((x | !y) ^ z) & 1, ((x | (!y & 1)) ^ z) & 1);
        assert_eq!((x & z) | (y & !z), (x & z) | (y & (!z & 1)));
        assert_eq!((x ^ (y | !z)) & 1, (x ^ (y | (!z & 1))) & 1);
    }

    let mut s = 0xfeed_face_cafe_beef_u64;
    let mut next_u32 = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as u32
    };
    for _ in 0..10_000 {
        let (x, y, z) = (next_u32(), next_u32(), next_u32());
        assert_eq!(x ^ (y ^ z), (x ^ y) ^ z);
        assert_eq!(z ^ (x & (y ^ z)), (x & y) | (!x & z));
        assert_eq!((x | !y) ^ z, !(!x & y) ^ z);
        assert_eq!((x & z) | (y & !z), y ^ (z & (x ^ y)));
        assert_eq!(x ^ (y | !z), x ^ !(!y & z));
    }
}

#[test]
fn ab9601_and_iso_10118_3_vectors() {
    let vectors: &[(&[u8], &str)] = &[
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "b0e20b6e3116640286ed3a87a5713079b21f5189",
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
        ),
    ];

    for &(msg, expected_hex) in vectors {
        let expected = hex_to_bytes::<20>(expected_hex);
        assert_eq!(external_ripemd160(msg), expected);
        assert_eq!(ripemd160(msg), expected, "one-shot failed for len={}", msg.len());
        assert_eq!(ab9601_reference(msg), expected);

        let mut hasher = Ripemd160::default();
        hasher.update(msg);
        assert_eq!(hasher.bytes_hashed(), msg.len() as u64);
        assert_eq!(hasher.finalize(), expected, "streaming failed for len={}", msg.len());
    }
}

#[test]
fn million_a_ab9601_vector() {
    let expected = hex_to_bytes::<20>("52783243c1697bdbe16d37f97f68f08325dc1528");

    let data = vec![b'a'; 1_000_000];
    assert_eq!(external_ripemd160(&data), expected);
    assert_eq!(ripemd160(&data), expected);

    let mut h = Ripemd160::new();
    for chunk in data.chunks(1000) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), expected);

    let mut h2 = Ripemd160::new();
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
/// against both the independent AB-9601 reference implementation and the `ripemd` crate.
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
        let expected = ab9601_reference(msg);
        assert_eq!(expected, external_ripemd160(msg));
        assert_eq!(ripemd160(msg), expected, "one-shot mismatch at len={len}");

        for chunk_size in [1, 2, 3, 7, 15, 20, 31, 32, 55, 56, 63, 64, 65, 127, 128, 129] {
            let mut h = Ripemd160::new();
            for part in msg.chunks(chunk_size) {
                h.update(part);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "streaming mismatch at len={len}, chunk_size={chunk_size}"
            );
        }

        let mut reusable = Ripemd160::new();
        reusable.update(msg);
        assert_eq!(reusable.finalize_reset(), expected);
        assert_eq!(reusable.bytes_hashed(), 0);
        reusable.update(b"abc");
        assert_eq!(reusable.finalize(), ABC_CONST);
    }
}

/// Chained feedback Monte Carlo test (`MD_i = RIPEMD160(MD_{i-3} || MD_{i-2} || MD_{i-1})`),
/// exercising 5,000 chained 60-byte (two-block padded) hashes against `ab9601_reference` and `ripemd`.
#[test]
fn monte_carlo_chain() {
    let mut seed = [0u8; DIGEST_SIZE];
    for checkpoint in 0..5 {
        let mut md0 = seed;
        let mut md1 = seed;
        let mut md2 = seed;

        let mut ref0 = seed;
        let mut ref1 = seed;
        let mut ref2 = seed;

        for step_idx in 0..1000 {
            let mut concat = [0u8; 60];
            concat[..20].copy_from_slice(&md0);
            concat[20..40].copy_from_slice(&md1);
            concat[40..60].copy_from_slice(&md2);

            let next = ripemd160(&concat);
            let next_stream = Ripemd160::new()
                .chain_update(&md0)
                .chain_update(&md1)
                .chain_update(&md2)
                .finalize();
            assert_eq!(next, next_stream);
            if step_idx == 0 || step_idx == 999 {
                assert_eq!(next, external_ripemd160(&concat));
            }

            let mut ref_concat = [0u8; 60];
            ref_concat[..20].copy_from_slice(&ref0);
            ref_concat[20..40].copy_from_slice(&ref1);
            ref_concat[40..60].copy_from_slice(&ref2);
            let next_ref = ab9601_reference(&ref_concat);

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

    let mut prefix = Ripemd160::new();
    prefix.update(&msg[..128]);
    let mid = prefix.midstate();
    assert_eq!(prefix.bytes_hashed(), 128);

    let mut resumed = Ripemd160::from_midstate(mid, 128);
    resumed.update(&msg[128..]);
    assert_eq!(resumed.finalize(), ripemd160(&msg));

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
    let _ = Ripemd160::from_midstate(IV, 65);
}

#[test]
#[should_panic(expected = "2^64-1 bit limit")]
fn from_midstate_rejects_excess_byte_count() {
    let _ = Ripemd160::from_midstate(IV, (MAX_INPUT_LEN + 1) & !63);
}

#[test]
#[should_panic(expected = "maximum length")]
fn update_rejects_overflow_past_limit() {
    let aligned_near_max = MAX_INPUT_LEN & !63;
    let mut h = Ripemd160::from_midstate(IV, aligned_near_max);
    let extra = [0u8; 64];
    h.update(&extra);
}

#[cfg(feature = "std")]
#[test]
fn std_io_write_integration() {
    use std::io::Write;

    let mut hasher = Ripemd160::new();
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

    let mut hasher = Ripemd160::new();
    StdWrite::write_all(&mut hasher, b"abcdbcdecdefdefgefghfghighij").unwrap();
    assert_eq!(AmpWrite::write(&mut hasher, b"hijkijkljklm").unwrap(), 12);
    AmpWrite::write_all(&mut hasher, b"klmnlmnomnopnopq").unwrap();
    AmpWrite::flush(&mut hasher).unwrap();
    assert_eq!(hasher.finalize(), STREAMING_CONST);
}
