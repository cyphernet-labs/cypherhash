use cypherhash::sha256::{BLOCK_SIZE, DIGEST_SIZE, Sha256, sha256};
use std::fs;
use std::path::PathBuf;

fn digest_to_hex(digest: &[u8; DIGEST_SIZE]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(DIGEST_SIZE * 2);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_to_digest(hex: &str) -> [u8; DIGEST_SIZE] {
    assert_eq!(hex.len(), DIGEST_SIZE * 2);
    let bytes = hex.as_bytes();
    let mut out = [0u8; DIGEST_SIZE];
    for i in 0..DIGEST_SIZE {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hamming_distance(a: &[u8; DIGEST_SIZE], b: &[u8; DIGEST_SIZE]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

/// Deterministic SplitMix64 generator for reproducible differential fuzzing.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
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

/// Exhaustively compares `cypherhash::sha256` and `cypherhash::Sha256` against `::sha256::digest`
/// for every single byte length `0..=2048` (2,049 distinct lengths = 0..=32 full blocks).
#[test]
fn exhaustive_length_sweep_0_to_2048_against_sha256_crate() {
    let mut rng = SplitMix64::new(0x243f_6a88_85a3_08d3);
    let mut master = vec![0u8; 2048];
    rng.fill_bytes(&mut master);

    let mut reusable = Sha256::new();

    for len in 0..=master.len() {
        let msg = &master[..len];
        let expected = hex_to_digest(&::sha256::digest(msg));

        assert_eq!(
            sha256(msg),
            expected,
            "one-shot disagreed with `sha256` crate at len={len}"
        );

        // Stream with irregular step derived from `len`
        let step = (len % 73) + 1;
        for chunk in msg.chunks(step) {
            reusable.update(chunk);
        }
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(
            reusable.finalize_reset(),
            expected,
            "streaming disagreed with `sha256` crate at len={len}, step={step}"
        );
    }
}

/// Tests all 3-way partition splits `(0 <= i <= j <= len)` across critical padding and block
/// boundaries (`55/56`, `63/64`, `119/120`, `127/128`, `183/184`, `191/192`), verifying that
/// internal 64-byte buffer filling, direct slice compression, and remainder tail handling agree
/// with `::sha256::digest` under every possible split (> 35,000 streaming partitions).
#[test]
fn exhaustive_three_chunk_boundary_partitions_against_sha256_crate() {
    let mut rng = SplitMix64::new(0x1319_8a2e_0370_7344);
    let mut data = [0u8; 192];
    rng.fill_bytes(&mut data);

    let critical_lengths = [
        0usize, 1, 2, 31, 32, 54, 55, 56, 57, 62, 63, 64, 65, 118, 119, 120, 121, 127, 128, 129,
        183, 184, 191, 192,
    ];

    let mut partition_count = 0usize;
    for &len in &critical_lengths {
        let msg = &data[..len];
        let expected = hex_to_digest(&::sha256::digest(msg));
        assert_eq!(sha256(msg), expected);

        for i in 0..=len {
            for j in i..=len {
                let got = Sha256::new()
                    .chain_update(&msg[..i])
                    .chain_update(&msg[i..j])
                    .chain_update(&msg[j..])
                    .finalize();
                assert_eq!(
                    got, expected,
                    "3-chunk split mismatch at len={len}, splits=({i}, {j})"
                );
                partition_count += 1;
            }
        }
    }
    assert!(partition_count > 35_000);
}

/// Tests all 1,912 single-bit-flip ("walking 1s" and "walking 0s") vectors across 55-byte,
/// 56-byte, and 64-byte messages against `::sha256::digest`, while also verifying the strict
/// avalanche property (~128 of 256 digest bits flip for every single-bit input change).
#[test]
fn walking_bits_and_avalanche_against_sha256_crate() {
    // 1. Walking 1s across all 512 bit positions of a 64-byte zero block
    let base_zero_64 = [0u8; 64];
    let base_zero_64_digest = sha256(&base_zero_64);
    assert_eq!(
        digest_to_hex(&base_zero_64_digest),
        ::sha256::digest(&base_zero_64[..])
    );

    for bit in 0..512 {
        let mut msg = [0u8; 64];
        msg[bit / 8] |= 1u8 << (7 - (bit % 8));
        let got = sha256(&msg);
        assert_eq!(
            digest_to_hex(&got),
            ::sha256::digest(&msg[..]),
            "walking-1 (64B) mismatch at bit {bit}"
        );
        let dist = hamming_distance(&base_zero_64_digest, &got);
        assert!(
            (80..=176).contains(&dist),
            "unexpected avalanche Hamming distance {dist} at 64B walking-1 bit {bit}"
        );
    }

    // 2. Walking 0s across all 512 bit positions of a 64-byte 0xff block
    let base_ones_64 = [0xffu8; 64];
    let base_ones_64_digest = sha256(&base_ones_64);
    assert_eq!(
        digest_to_hex(&base_ones_64_digest),
        ::sha256::digest(&base_ones_64[..])
    );

    for bit in 0..512 {
        let mut msg = [0xffu8; 64];
        msg[bit / 8] &= !(1u8 << (7 - (bit % 8)));
        let got = sha256(&msg);
        assert_eq!(
            digest_to_hex(&got),
            ::sha256::digest(&msg[..]),
            "walking-0 (64B) mismatch at bit {bit}"
        );
        let dist = hamming_distance(&base_ones_64_digest, &got);
        assert!(
            (80..=176).contains(&dist),
            "unexpected avalanche Hamming distance {dist} at 64B walking-0 bit {bit}"
        );
    }

    // 3. Walking 1s across all 440 bits of a 55-byte (1-block padded) message
    let base_55 = [0u8; 55];
    let base_55_digest = sha256(&base_55);
    for bit in 0..(55 * 8) {
        let mut msg = [0u8; 55];
        msg[bit / 8] |= 1u8 << (7 - (bit % 8));
        let got = sha256(&msg);
        assert_eq!(digest_to_hex(&got), ::sha256::digest(&msg[..]));
        let dist = hamming_distance(&base_55_digest, &got);
        assert!((80..=176).contains(&dist));
    }

    // 4. Walking 1s across all 448 bits of a 56-byte (2-block padded) message
    let base_56 = [0u8; 56];
    let base_56_digest = sha256(&base_56);
    for bit in 0..(56 * 8) {
        let mut msg = [0u8; 56];
        msg[bit / 8] |= 1u8 << (7 - (bit % 8));
        let got = sha256(&msg);
        assert_eq!(digest_to_hex(&got), ::sha256::digest(&msg[..]));
        let dist = hamming_distance(&base_56_digest, &got);
        assert!((80..=176).contains(&dist));
    }
}

/// Sweeps all 256 byte values (`0x00..=0xff`) repeated to 10 critical lengths (`2,560` vectors)
/// against `::sha256::digest`.
#[test]
fn all_256_repeated_byte_patterns_against_sha256_crate() {
    let lengths = [1usize, 32, 55, 56, 63, 64, 65, 119, 120, 128];
    for byte in 0u8..=u8::MAX {
        let buf = [byte; 128];
        for &len in &lengths {
            let msg = &buf[..len];
            let expected = hex_to_digest(&::sha256::digest(msg));
            assert_eq!(
                sha256(msg),
                expected,
                "repeated byte 0x{byte:02x} one-shot mismatch at len={len}"
            );
            let streamed = Sha256::new()
                .chain_update(&msg[..len / 3])
                .chain_update(&msg[len / 3..])
                .finalize();
            assert_eq!(
                streamed, expected,
                "repeated byte 0x{byte:02x} streaming mismatch at len={len}"
            );
        }
    }
}

/// Runs 2,500 deterministic random differential test cases (`0..=8,192` bytes) against
/// `::sha256::digest`, simultaneously exercising irregular streaming chunks, empty updates,
/// mid-stream `Clone` forking, `finalize_reset` state reuse, and `from_midstate` resumption.
#[test]
fn randomized_2500_fuzz_cases_against_sha256_crate() {
    let mut rng = SplitMix64::new(0xa409_3822_299f_31d0);
    let mut scratch = vec![0u8; 8192];
    let mut reusable = Sha256::new();

    let boundary_hotspots = [
        0usize, 1, 54, 55, 56, 57, 62, 63, 64, 65, 118, 119, 120, 121, 127, 128, 129, 255, 256,
    ];

    for case_idx in 0..2500usize {
        let r = rng.next_u64() as usize;
        let len = if case_idx.is_multiple_of(3) {
            boundary_hotspots[r % boundary_hotspots.len()]
        } else if case_idx.is_multiple_of(5) {
            r % 8193
        } else {
            r % 1025
        };

        let msg = &mut scratch[..len];
        rng.fill_bytes(msg);

        let expected_hex = ::sha256::digest(&*msg);
        let expected = hex_to_digest(&expected_hex);

        // 1. One-shot check
        assert_eq!(
            sha256(msg),
            expected,
            "fuzz case {case_idx} (len={len}) one-shot mismatch"
        );

        // 2. Irregular streaming with interspersed empty slices + mid-stream Clone fork
        let mut offset = 0usize;
        let mut forked: Option<(Sha256, usize)> = None;
        let mut midstate_snapshot: Option<([u32; 8], usize)> = None;

        while offset < len {
            if rng.next_u64() & 7 == 0 {
                reusable.update(&[]);
            }
            let max_chunk = ((rng.next_u64() as usize) % 193) + 1;
            let end = (offset + max_chunk).min(len);
            reusable.update(&msg[offset..end]);
            offset = end;

            if forked.is_none() && offset >= len / 2 {
                forked = Some((reusable.clone(), offset));
            }
            if midstate_snapshot.is_none() && offset > 0 && offset.is_multiple_of(BLOCK_SIZE) {
                midstate_snapshot = Some((reusable.midstate(), offset));
            }
        }
        reusable.update(&[]);
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(
            reusable.finalize_reset(),
            expected,
            "fuzz case {case_idx} (len={len}) reusable streaming mismatch"
        );
        assert_eq!(reusable.bytes_hashed(), 0);

        // 3. Verify forked `Clone` state with a divergent suffix matches `::sha256::digest`
        if let Some((mut fork_hasher, fork_pos)) = forked {
            let suffix = [0x5au8, 0xc3, (case_idx & 0xff) as u8, 0x80, 0x00];
            fork_hasher.update(&suffix);

            let mut fork_msg = msg[..fork_pos].to_vec();
            fork_msg.extend_from_slice(&suffix);
            assert_eq!(
                digest_to_hex(&fork_hasher.finalize()),
                ::sha256::digest(&fork_msg),
                "fuzz case {case_idx} mid-stream clone fork mismatch"
            );
        }

        // 4. Verify `from_midstate` resumption whenever an aligned boundary was hit
        if let Some((mid, aligned_off)) = midstate_snapshot {
            let resumed = Sha256::from_midstate(mid, aligned_off as u64)
                .chain_update(&msg[aligned_off..])
                .finalize();
            assert_eq!(
                resumed, expected,
                "fuzz case {case_idx} midstate resume mismatch at offset {aligned_off}"
            );
        }
    }
}

/// Exercises `sha256`'s polymorphic input traits (`&str`, `String`, `&[u8]`, `Vec<u8>`, `char`)
/// and filesystem `try_digest(&Path)` against `cypherhash`.
#[test]
fn sha256_crate_polymorphic_and_file_try_digest_differential() {
    // 1. Multi-scalar UTF-8 `char` inputs supported by `::sha256::digest(char)`
    for ch in ['\0', 'a', 'Z', '0', 'π', '€', '漢', '🦀', '\u{10FFFF}'] {
        let mut utf8 = [0u8; 4];
        let encoded = ch.encode_utf8(&mut utf8);
        assert_eq!(
            digest_to_hex(&sha256(encoded.as_bytes())),
            ::sha256::digest(ch),
            "char digest mismatch for U+{:04X}",
            ch as u32
        );
    }

    // 2. `&str` and `String` inputs
    let strings = [
        "",
        "cypherhash",
        "Pure safe Rust SHA-256 targeting AMD64, ARM64, Cortex-M, and RISC-V",
        "αβγδεζηθικλμνξοπρστυφχψω — こんにちは世界 — 🚀🔒",
    ];
    for s in strings {
        let hex_got = digest_to_hex(&sha256(s.as_bytes()));
        assert_eq!(hex_got, ::sha256::digest(s));
        assert_eq!(hex_got, ::sha256::digest(s.to_owned()));
        assert_eq!(hex_got, ::sha256::digest(s.as_bytes().to_vec()));
    }

    // 3. Filesystem `::sha256::try_digest(&Path)` across critical file sizes
    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    let mut rng = SplitMix64::new(0x082e_fa98_ec4e_6c89);
    let temp_path = std::env::temp_dir().join(format!(
        "cypherhash_sha256_test_{}.bin",
        std::process::id()
    ));
    let guard = TempFileGuard(temp_path);

    for file_size in [0usize, 1, 55, 56, 63, 64, 65, 512, 4097, 32_768] {
        let mut content = vec![0u8; file_size];
        rng.fill_bytes(&mut content);
        fs::write(&guard.0, &content).expect("write temp test vector file");

        let from_file_crate = ::sha256::try_digest(guard.0.as_path()).expect("sha256::try_digest");
        assert_eq!(
            digest_to_hex(&sha256(&content)),
            from_file_crate,
            "file try_digest mismatch for size={file_size}"
        );

        #[cfg(feature = "std")]
        {
            let mut reader = fs::File::open(&guard.0).expect("open temp test file");
            let mut writer_hasher = Sha256::new();
            std::io::copy(&mut reader, &mut writer_hasher).expect("io::copy into Sha256");
            assert_eq!(digest_to_hex(&writer_hasher.finalize()), from_file_crate);
        }
    }
}

macro_rules! payload_scale_differential_tests {
    ($( $fn_name:ident : ($size:expr, $seed:expr) ),+ $(,)?) => {
        $(
            #[test]
            fn $fn_name() {
                let mut rng = SplitMix64::new($seed);
                let mut payload = vec![0u8; $size];
                rng.fill_bytes(&mut payload);

                let expected = hex_to_digest(&::sha256::digest(&payload));
                assert_eq!(sha256(&payload), expected);

                let mut stream = Sha256::new();
                for part in payload.chunks(389) {
                    stream.update(part);
                }
                assert_eq!(stream.finalize(), expected);
            }
        )+
    };
}

payload_scale_differential_tests! {
    diff_scale_1_kib: (1024, 0x1111_2222_3333_4444),
    diff_scale_4_kib: (4 * 1024, 0x2222_3333_4444_5555),
    diff_scale_16_kib: (16 * 1024, 0x3333_4444_5555_6666),
    diff_scale_64_kib: (64 * 1024, 0x4444_5555_6666_7777),
    diff_scale_256_kib: (256 * 1024, 0x5555_6666_7777_8888),
    diff_scale_1_mib: (1024 * 1024, 0x6666_7777_8888_9999),
}

#[test]
fn const_compile_time_digests_match_sha256_crate() {
    const C0: [u8; DIGEST_SIZE] = sha256(b"");
    const C55: [u8; DIGEST_SIZE] =
        sha256(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456");
    const C56: [u8; DIGEST_SIZE] =
        sha256(b"0123456789abcdef0123456789abcdef0123456789abcdef01234567");
    const C64: [u8; DIGEST_SIZE] =
        sha256(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    const C_CHAIN: [u8; DIGEST_SIZE] = Sha256::new()
        .chain_update(b"compile-")
        .chain_update(b"time-")
        .chain_update(b"const-sha256-evaluation-across-multiple-64-byte-blocks-for-audit!")
        .finalize();

    assert_eq!(digest_to_hex(&C0), ::sha256::digest(b""));
    assert_eq!(
        digest_to_hex(&C55),
        ::sha256::digest(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456")
    );
    assert_eq!(
        digest_to_hex(&C56),
        ::sha256::digest(b"0123456789abcdef0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(
        digest_to_hex(&C64),
        ::sha256::digest(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        digest_to_hex(&C_CHAIN),
        ::sha256::digest(
            "compile-time-const-sha256-evaluation-across-multiple-64-byte-blocks-for-audit!"
        )
    );
}

/// Builds a 256-leaf binary Merkle tree (511 SHA-256 evaluations) with both `cypherhash` and
/// `::sha256::digest` to verify chained internal-node `64`-byte exact-block hashing.
#[test]
fn merkle_tree_256_leaves_differential_against_sha256_crate() {
    let mut rng = SplitMix64::new(0xdead_beef_cafe_f00d);
    let mut cypher_layer = Vec::with_capacity(256);
    let mut ext_layer = Vec::with_capacity(256);

    for i in 0..256usize {
        let mut leaf = vec![0u8; (i * 17) % 150];
        rng.fill_bytes(&mut leaf);
        let d_cypher = sha256(&leaf);
        let d_ext = hex_to_digest(&::sha256::digest(&leaf));
        assert_eq!(d_cypher, d_ext);
        cypher_layer.push(d_cypher);
        ext_layer.push(d_ext);
    }

    while cypher_layer.len() > 1 {
        let mut next_cypher = Vec::with_capacity(cypher_layer.len() / 2);
        let mut next_ext = Vec::with_capacity(ext_layer.len() / 2);

        for (pair_c, pair_e) in cypher_layer
            .as_chunks::<2>()
            .0
            .iter()
            .zip(ext_layer.as_chunks::<2>().0.iter())
        {
            let node_c = Sha256::new()
                .chain_update(&pair_c[0])
                .chain_update(&pair_c[1])
                .finalize();

            let mut concat = [0u8; 64];
            concat[..32].copy_from_slice(&pair_e[0]);
            concat[32..].copy_from_slice(&pair_e[1]);
            let node_e = hex_to_digest(&::sha256::digest(&concat[..]));

            assert_eq!(node_c, node_e);
            next_cypher.push(node_c);
            next_ext.push(node_e);
        }

        cypher_layer = next_cypher;
        ext_layer = next_ext;
    }

    assert_eq!(cypher_layer[0], ext_layer[0]);
}
