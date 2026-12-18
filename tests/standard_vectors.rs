use cypherhash::sha256::{
    BLOCK_SIZE, DIGEST_SIZE, IV, Sha256, compress_block, compress_blocks, sha256,
};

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
    hex_to_vec(hex).try_into().expect("32-byte SHA-256 digest")
}

fn digest_to_hex(digest: &[u8; DIGEST_SIZE]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(DIGEST_SIZE * 2);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Verifies `msg` against an authoritative standard `expected_hex` digest across:
/// 1. `::sha256::digest` (external `sha256` dev-dependency crate)
/// 2. `cypherhash::sha256` (one-shot)
/// 3. `cypherhash::Sha256` (single-call streaming, prime-sized chunks, and `finalize_reset`)
fn assert_standard_vector(label: &str, msg: &[u8], expected_hex: &str) {
    let expected = hex_to_digest(expected_hex);
    let expected_lower = digest_to_hex(&expected);

    assert_eq!(
        ::sha256::digest(msg),
        expected_lower,
        "[{label}] external `sha256` crate disagreed with standard vector (len={})",
        msg.len()
    );

    assert_eq!(
        sha256(msg),
        expected,
        "[{label}] one-shot sha256 mismatch (len={})",
        msg.len()
    );

    let mut single = Sha256::new();
    single.update(msg);
    assert_eq!(single.bytes_hashed(), msg.len() as u64);
    assert_eq!(
        single.finalize_reset(),
        expected,
        "[{label}] streaming finalize_reset mismatch (len={})",
        msg.len()
    );
    assert_eq!(single.bytes_hashed(), 0);

    for chunk_size in [1usize, 7, 31, 55, 56, 63, 64, 65, 137] {
        let mut chunked = Sha256::default();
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

// Individual named standard-vector tests covering FIPS 180-4, IETF RFC 6234, padding boundaries,
// ASCII/pangram benchmarks, and UTF-8 multi-byte inputs.
standard_vector_tests! {
    std_vec_empty: (
        "FIPS 180-4 empty string",
        b"",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ),
    std_vec_single_a: (
        "NIST single 'a'",
        b"a",
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
    ),
    std_vec_abc: (
        "FIPS 180-4 / RFC 6234 TEST1 'abc'",
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    ),
    std_vec_fips_448bit: (
        "FIPS 180-4 / RFC 6234 TEST2_1 (448 bits, 2-block pad)",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    ),
    std_vec_fips_896bit: (
        "FIPS 180-4 / RFC 6234 TEST2_2 (896 bits, 2 blocks)",
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    ),
    std_vec_rfc6234_test6_0x19: (
        "RFC 6234 TEST6 single 0x19 byte",
        b"\x19",
        "68aa2e2ee5dff96e3355e6c7ee373e3d6a4e17f75f9518d843709c0c9bc3e3d4"
    ),
    std_vec_single_nul: (
        "single NUL byte 0x00",
        b"\x00",
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    ),
    std_vec_single_0x80: (
        "single 0x80 padding-marker byte",
        b"\x80",
        "76be8b528d0075f7aae98d6fa57a6d3c83ae480a8469e668d7b0af968995ac71"
    ),
    std_vec_single_0xff: (
        "single 0xff byte",
        b"\xff",
        "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89"
    ),
    std_vec_nul_32: (
        "32 NUL bytes (256 zero bits)",
        &[0u8; 32],
        "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
    ),
    std_vec_nul_55_max_one_block: (
        "55 NUL bytes (max 1-block padded payload)",
        &[0u8; 55],
        "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7"
    ),
    std_vec_nul_56_min_two_blocks: (
        "56 NUL bytes (min 2-block padded payload)",
        &[0u8; 56],
        "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb"
    ),
    std_vec_nul_63: (
        "63 NUL bytes (1 byte shy of full block)",
        &[0u8; 63],
        "c7723fa1e0127975e49e62e753db53924c1bd84b8ac1ac08df78d09270f3d971"
    ),
    std_vec_nul_64_exact_block: (
        "64 NUL bytes (exact 1 full block + full padding block)",
        &[0u8; 64],
        "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
    ),
    std_vec_nul_65: (
        "65 NUL bytes (1 full block + 1 byte)",
        &[0u8; 65],
        "98ce42deef51d40269d542f5314bef2c7468d401ad5d85168bfab4c0108f75f7"
    ),
    std_vec_nul_119_max_two_blocks: (
        "119 NUL bytes (max 2-block padded payload)",
        &[0u8; 119],
        "f616b0d54e78571a9611f343c9f8e022e859e920381ab0e4d3da01e193a7bd7e"
    ),
    std_vec_nul_120_min_three_blocks: (
        "120 NUL bytes (min 3-block padded payload)",
        &[0u8; 120],
        "6edd9f6f9cc92cded36e6c4a580933f9c9f1b90562b46903b806f21902a1a54f"
    ),
    std_vec_nul_127: (
        "127 NUL bytes (1 byte shy of 2 full blocks)",
        &[0u8; 127],
        "15dae5979058bfbf4f9166029b6e340ea3ca374fef578a11dc9e6e923860d7ae"
    ),
    std_vec_nul_128_exact_two_blocks: (
        "128 NUL bytes (exact 2 full blocks + full padding block)",
        &[0u8; 128],
        "38723a2e5e8a17aa7950dc008209944e898f69a7bd10a23c839d341e935fd5ca"
    ),
    std_vec_0x80_55: (
        "55 x 0x80 bytes",
        &[0x80u8; 55],
        "50c291058d953fe1f35ad58a40371040418527c3303c99819b5ae66333a034f2"
    ),
    std_vec_0x80_56: (
        "56 x 0x80 bytes",
        &[0x80u8; 56],
        "ab44ecde4bac7f799c8588f617770b1a5877bead1a4bee5d3d848cd41b8855a0"
    ),
    std_vec_0x80_63: (
        "63 x 0x80 bytes",
        &[0x80u8; 63],
        "19cac792c6caf6b1218607e8a46fcea40d7c7bade71844a331aa841223bcc2f1"
    ),
    std_vec_0x80_64: (
        "64 x 0x80 bytes",
        &[0x80u8; 64],
        "1df1b7ce1fd8fcbe20cde61646875e54fe38d8945ea7911afd59e025cc520a68"
    ),
    std_vec_0xff_55: (
        "55 x 0xff bytes",
        &[0xffu8; 55],
        "aadaed00a3c5fbb8072ae7f1984ba8199fbe5272de427d11eaf31583af37db51"
    ),
    std_vec_0xff_56: (
        "56 x 0xff bytes",
        &[0xffu8; 56],
        "528ff50ab05e77bbbd224a9ec86165dbb6824a9a9efb544be0a1d57d5b416457"
    ),
    std_vec_0xff_63: (
        "63 x 0xff bytes",
        &[0xffu8; 63],
        "d12449c8124182545ae91924286cc6af13528bcf62a5ddbd5e00b891fffc1b48"
    ),
    std_vec_0xff_64: (
        "64 x 0xff bytes",
        &[0xffu8; 64],
        "8667e718294e9e0df1d30600ba3eeb201f764aad2dad72748643e4a285e1d1f7"
    ),
    std_vec_ascii_55_hex: (
        "55-byte hex ASCII boundary",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456",
        "72fa96f64bf2dd082aafb08cf80ed17f5b3d2c6cd527c4b138b69506f5e5c173"
    ),
    std_vec_ascii_64_hex: (
        "64-byte hex ASCII boundary",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"
    ),
    std_vec_hello: (
        "hello",
        b"hello",
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    ),
    std_vec_hello_world: (
        "hello world",
        b"hello world",
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    ),
    std_vec_message_digest: (
        "message digest",
        b"message digest",
        "f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650"
    ),
    std_vec_lowercase_alphabet: (
        "a..z alphabet",
        b"abcdefghijklmnopqrstuvwxyz",
        "71c480df93d6ae2f1efad1447c66c9525e316218cf51fc8d9ed832f2daf18b73"
    ),
    std_vec_alphanumeric_62: (
        "A..Za..z0..9",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "db4bfcbd4da0cd85a60c3c37d3fbd8805c77f15fc6b1fdfe614ee0a7c8fdb4c0"
    ),
    std_vec_numeric_80: (
        "80 numeric digits",
        b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "f371bc4a311f2b009eef952dd83ca80e2b60026c8e935592d0f9c308453c813e"
    ),
    std_vec_quick_brown_fox: (
        "quick brown fox (no period)",
        b"The quick brown fox jumps over the lazy dog",
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    ),
    std_vec_quick_brown_fox_period: (
        "quick brown fox (with period)",
        b"The quick brown fox jumps over the lazy dog.",
        "ef537f25c895bfa782526529a9b63d97aa631564d5d789c2b765448c8635fb6c"
    ),
    std_vec_german_pangram: (
        "German ISO/DIN pangram",
        b"Franz jagt im komplett verwahrlosten Taxi quer durch Bayern",
        "d32b568cd1b96d459e7291ebf4b25d007f275c9f13149beeb782fac0716613f8"
    ),
    std_vec_utf8_pi: (
        "UTF-8 Greek pi (sha256 crate doc vector)",
        "π".as_bytes(),
        "2617fcb92baa83a96341de050f07a3186657090881eae6b833f66a035600f35a"
    ),
}

struct CavpMsgVector {
    bit_len: usize,
    msg: Vec<u8>,
    md_hex: String,
}

/// Parses NIST CAVP byte-oriented `.rsp` files (`SHA256ShortMsg.rsp`, `SHA256LongMsg.rsp`).
/// Per NIST SHAVS rules, when `Len = 0`, `Msg = 00` is a placeholder for the empty byte string.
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
fn nist_cavp_short_msg_all_65_vectors() {
    let rsp = include_str!("vectors/SHA256ShortMsg.rsp");
    let vectors = parse_nist_cavp_msg_rsp(rsp);
    assert_eq!(vectors.len(), 65, "NIST SHA256ShortMsg.rsp must have 65 vectors (0..=512 bits)");

    for (idx, v) in vectors.iter().enumerate() {
        assert_eq!(v.bit_len, idx * 8);
        assert_standard_vector(&format!("NIST ShortMsg Len={}", v.bit_len), &v.msg, &v.md_hex);
    }
}

#[test]
fn nist_cavp_long_msg_all_64_vectors() {
    let rsp = include_str!("vectors/SHA256LongMsg.rsp");
    let vectors = parse_nist_cavp_msg_rsp(rsp);
    assert_eq!(vectors.len(), 64, "NIST SHA256LongMsg.rsp must have 64 vectors");

    for v in &vectors {
        let expected = hex_to_digest(&v.md_hex);
        assert_eq!(::sha256::digest(&v.msg), digest_to_hex(&expected));
        assert_eq!(sha256(&v.msg), expected, "LongMsg one-shot failed at Len={}", v.bit_len);

        for step in [13usize, 55, 64, 65, 251, 1024] {
            let mut h = Sha256::new();
            for part in v.msg.chunks(step) {
                h.update(part);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "LongMsg streaming failed at Len={}, step={step}",
                v.bit_len
            );
        }

        let aligned_prefix = (v.msg.len() / 2) & !(BLOCK_SIZE - 1);
        if aligned_prefix > 0 {
            let mut prefix = Sha256::new();
            prefix.update(&v.msg[..aligned_prefix]);
            let resumed_digest = Sha256::from_midstate(prefix.midstate(), aligned_prefix as u64)
                .chain_update(&v.msg[aligned_prefix..])
                .finalize();
            assert_eq!(
                resumed_digest, expected,
                "LongMsg midstate resume failed at Len={}, prefix={aligned_prefix}",
                v.bit_len
            );
        }
    }
}

#[test]
fn nist_cavp_monte_carlo_all_100_checkpoints_and_intermediates() {
    let rsp = include_str!("vectors/SHA256Monte.rsp");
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

    assert_eq!(checkpoints.len(), 100, "NIST SHA256Monte.rsp must contain 100 checkpoints");

    // Official inner-loop intermediate digests from NIST `SHA256Monte.txt` (`i = 3..=7`)
    let count0_inner: [[u8; 32]; 5] = [
        hex_to_digest("48ce52ff25e30519ea7a047d23869065c3c6ed7bde0c9069e15fd4deb747e259"),
        hex_to_digest("97efafc7b88178ee7ee1fb8c60e2d0b54f6deba3691b2609affd8f5f48332cc1"),
        hex_to_digest("8f154b54aa42287c750054cd28891157e2df69b02d8e85a32bc732e4670deefe"),
        hex_to_digest("ddd34a19e6fc2c0d57e916354989b8aa11264f46b3b94f56fd7d92afb0689d52"),
        hex_to_digest("445722593a6d09ae9328cbb522acf6a8aa9146db8bf712f7a34caaf8b3420dc7"),
    ];
    let count1_inner: [[u8; 32]; 5] = [
        hex_to_digest("6bb3e49500e0295ae5527353daf26c05771cb4739a107469cdaf4bb5d97d05e5"),
        hex_to_digest("f05dda6f7bf694a690fd95dbf05c1992647450415af3f570c35118b4e6821df6"),
        hex_to_digest("97132588e91d7ba8244df35b880957c76c99461f487ee5a4081152c93b30a152"),
        hex_to_digest("46aef51b638aaba3e779e67c62f672bae892ce7c2879fb762b55a19ebedf6841"),
        hex_to_digest("9d929dccbec3e19137b3a3ed4311c84c066adcff544faa4008ebb3f92bddbd9f"),
    ];

    let mut cur_seed = seed.expect("Seed present in SHA256Monte.rsp");
    let mut reusable_stream = Sha256::new();

    for (expected_idx, &(count, expected_md)) in checkpoints.iter().enumerate() {
        assert_eq!(count, expected_idx);
        let mut md0 = cur_seed;
        let mut md1 = cur_seed;
        let mut md2 = cur_seed;

        for inner in 0..1000 {
            let mut m = [0u8; 96];
            m[..32].copy_from_slice(&md0);
            m[32..64].copy_from_slice(&md1);
            m[64..96].copy_from_slice(&md2);

            let digest = sha256(&m);

            if count == 0 && inner < 5 {
                assert_eq!(digest, count0_inner[inner], "COUNT=0 inner i={} mismatch", inner + 3);
            }
            if count == 1 && inner < 5 {
                assert_eq!(digest, count1_inner[inner], "COUNT=1 inner i={} mismatch", inner + 3);
            }

            if inner == 0 || inner == 999 {
                reusable_stream.update(&md0);
                reusable_stream.update(&md1);
                reusable_stream.update(&md2);
                assert_eq!(reusable_stream.finalize_reset(), digest);
                assert_eq!(::sha256::digest(&m), digest_to_hex(&digest));
            }

            md0 = md1;
            md1 = md2;
            md2 = digest;
        }

        assert_eq!(md2, expected_md, "NIST SHA256Monte mismatch at COUNT = {count}");
        cur_seed = md2;
    }
}

#[test]
fn ietf_rfc_6234_test3_million_a() {
    let million_a = vec![b'a'; 1_000_000];
    let expected =
        hex_to_digest("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    assert_eq!(sha256(&million_a), expected);
    assert_eq!(::sha256::digest(&million_a), digest_to_hex(&expected));
}

#[test]
fn ietf_rfc_6234_test4_ten_exact_512bit_blocks() {
    let test4 = b"0123456701234567012345670123456701234567012345670123456701234567".repeat(10);
    assert_standard_vector(
        "RFC6234 TEST4 (10 x 512-bit blocks)",
        &test4,
        "594847328451bdfa85056225462cc1d867d877fb388df0ce35f25ab5562bfbb5",
    );
}

#[test]
fn ietf_rfc_6234_test8_binary_128bit() {
    let test8 = hex_to_vec("e3d72570dcdd787ce3887ab2cd684652");
    assert_standard_vector(
        "RFC6234 TEST8_256",
        &test8,
        "175ee69b02ba9b58e2b0a5fd13819cea573f3940a94f825128cf4209beabb4e8",
    );
}

#[test]
fn ietf_rfc_6234_test10_binary_163_bytes() {
    let test10 = hex_to_vec(
        "8326754e2277372f4fc12b20527afef0\
         4d8a056971b11ad57123a7c137760000\
         d7bef6f3c1f7a9083aa39d810db31077\
         7dab8b1e7f02b84a26c773325f8b2374\
         de7a4b5a58cb5c5cf35bcee6fb946e5b\
         d694fa593a8beb3f9d6592ecedaa66ca\
         82a29d0c51bcf9336230e5d784e4c0a4\
         3f8d79a30a165cbabe452b774b9c7109\
         a97d138f129228966f6c0adc106aad5a\
         9fdd30825769b2c671af6759df28eb39\
         3d54d6",
    );
    assert_eq!(test10.len(), 163);
    assert_standard_vector(
        "RFC6234 TEST10_256",
        &test10,
        "97dbca7df46d62c8a422c941dd7e835b8ad3361763f7e9b2d95f4f0da6e1ccbc",
    );
}

#[test]
fn ietf_rfc_6234_monte_carlo_randomtest_4000_steps() {
    let mut seed = hex_to_digest("f41ece2613e4573915696b5adcd51ca328be3bf566a9ca99c9ceb0279c1cb0a7");
    let expected_random = [
        hex_to_digest("83d28614d49c3adc1d6fc05db5f48037c056f8d2a4ce44ec6457dea5dd797cd1"),
        hex_to_digest("99dbe3127ef2e93dd9322d6a07909eb33b63995e529b3f954b8581621bb74d39"),
        hex_to_digest("8d4be295bb64661ca3c7efd129a2f725b33072dbdde32385b9a87b9af88ea76f"),
        hex_to_digest("40af5d3f9716b040df9408e31536b70ff906ec51b00447ca97d7dd97c12411f4"),
    ];

    for (j, &expected) in expected_random.iter().enumerate() {
        let mut md0 = seed;
        let mut md1 = seed;
        let mut md2 = seed;
        for _ in 3..1003 {
            let next = Sha256::new()
                .chain_update(&md0)
                .chain_update(&md1)
                .chain_update(&md2)
                .finalize();
            md0 = md1;
            md1 = md2;
            md2 = next;
        }
        assert_eq!(md2, expected, "RFC 6234 randomtest checkpoint {j} mismatch");
        seed = md2;
    }
}

/// Computes HMAC-SHA-256 (RFC 2104 / FIPS 198-1) using `cypherhash::Sha256`.
fn hmac_cypherhash(key: &[u8], data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed_key = sha256(key);
        k_block[..DIGEST_SIZE].copy_from_slice(&hashed_key);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let inner = Sha256::new()
        .chain_update(&ipad)
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(&opad)
        .chain_update(&inner)
        .finalize()
}

/// Computes HMAC-SHA-256 using the external `sha256` dev-dependency crate as an oracle.
fn hmac_external_sha256(key: &[u8], data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed_key = hex_to_digest(&::sha256::digest(key));
        k_block[..DIGEST_SIZE].copy_from_slice(&hashed_key);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_msg = Vec::with_capacity(BLOCK_SIZE + data.len());
    inner_msg.extend(k_block.iter().map(|b| b ^ 0x36));
    inner_msg.extend_from_slice(data);
    let inner = hex_to_digest(&::sha256::digest(&inner_msg));

    let mut outer_msg = [0u8; BLOCK_SIZE + DIGEST_SIZE];
    for (i, &kb) in k_block.iter().enumerate() {
        outer_msg[i] = kb ^ 0x5c;
    }
    outer_msg[BLOCK_SIZE..].copy_from_slice(&inner);
    hex_to_digest(&::sha256::digest(&outer_msg[..]))
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_1() {
    let key = [0x0bu8; 20];
    let expected =
        hex_to_digest("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(hmac_cypherhash(&key, b"Hi There"), expected);
    assert_eq!(hmac_external_sha256(&key, b"Hi There"), expected);
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_2_short_key() {
    let expected =
        hex_to_digest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    assert_eq!(hmac_cypherhash(b"Jefe", b"what do ya want for nothing?"), expected);
    assert_eq!(hmac_external_sha256(b"Jefe", b"what do ya want for nothing?"), expected);
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_3_combined_over_64b() {
    let key = [0xaau8; 20];
    let data = [0xddu8; 50];
    let expected =
        hex_to_digest("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    assert_eq!(hmac_cypherhash(&key, &data), expected);
    assert_eq!(hmac_external_sha256(&key, &data), expected);
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_4_sequential_key() {
    let key: Vec<u8> = (0x01u8..=0x19).collect();
    let data = [0xcdu8; 50];
    let expected =
        hex_to_digest("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    assert_eq!(hmac_cypherhash(&key, &data), expected);
    assert_eq!(hmac_external_sha256(&key, &data), expected);
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_5_truncated_128bit() {
    let key = [0x0cu8; 20];
    let prefix = hex_to_vec("a3b6167473100ee06e0c796c2955552b");
    let tag = hmac_cypherhash(&key, b"Test With Truncation");
    assert_eq!(&tag[..16], prefix.as_slice());
    assert_eq!(tag, hmac_external_sha256(&key, b"Test With Truncation"));
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_6_large_key_131b() {
    let key = [0xaau8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let expected =
        hex_to_digest("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    assert_eq!(hmac_cypherhash(&key, data), expected);
    assert_eq!(hmac_external_sha256(&key, data), expected);
}

#[test]
fn ietf_rfc_4231_hmac_sha256_case_7_large_key_and_large_data() {
    let key = [0xaau8; 131];
    let data = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let expected =
        hex_to_digest("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    assert_eq!(hmac_cypherhash(&key, data), expected);
    assert_eq!(hmac_external_sha256(&key, data), expected);
}

/// Computes HKDF-SHA-256 `(PRK, OKM)` per IETF RFC 5869 using `hmac_fn`.
fn hkdf_sha256<F>(hmac_fn: F, salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> ([u8; 32], Vec<u8>)
where
    F: Fn(&[u8], &[u8]) -> [u8; 32],
{
    let default_salt = [0u8; DIGEST_SIZE];
    let effective_salt = if salt.is_empty() { &default_salt[..] } else { salt };
    let prk = hmac_fn(effective_salt, ikm);

    let n = out_len.div_ceil(DIGEST_SIZE);
    let mut okm = Vec::with_capacity(n * DIGEST_SIZE);
    let mut t_prev: Vec<u8> = Vec::new();
    for counter in 1..=n {
        let mut input = Vec::with_capacity(t_prev.len() + info.len() + 1);
        input.extend_from_slice(&t_prev);
        input.extend_from_slice(info);
        input.push(counter as u8);
        let t_curr = hmac_fn(&prk, &input);
        okm.extend_from_slice(&t_curr);
        t_prev = t_curr.to_vec();
    }
    okm.truncate(out_len);
    (prk, okm)
}

#[test]
fn ietf_rfc_5869_hkdf_sha256_case_1_basic() {
    let ikm = [0x0bu8; 22];
    let salt: Vec<u8> = (0x00u8..=0x0c).collect();
    let info: Vec<u8> = (0xf0u8..=0xf9).collect();
    let expected_prk =
        hex_to_digest("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let expected_okm = hex_to_vec(
        "3cb25f25faacd57a90434f64d0362f2a\
         2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    );

    let (prk, okm) = hkdf_sha256(hmac_cypherhash, &salt, &ikm, &info, 42);
    let (ext_prk, ext_okm) = hkdf_sha256(hmac_external_sha256, &salt, &ikm, &info, 42);
    assert_eq!(prk, expected_prk);
    assert_eq!(okm, expected_okm);
    assert_eq!(prk, ext_prk);
    assert_eq!(okm, ext_okm);
}

#[test]
fn ietf_rfc_5869_hkdf_sha256_case_2_long_inputs_and_outputs() {
    let ikm: Vec<u8> = (0x00u8..=0x4f).collect();
    let salt: Vec<u8> = (0x60u8..=0xaf).collect();
    let info: Vec<u8> = (0xb0u8..=0xff).collect();
    let expected_prk =
        hex_to_digest("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244");
    let expected_okm = hex_to_vec(
        "b11e398dc80327a1c8e7f78c596a4934\
         4f012eda2d4efad8a050cc4c19afa97c\
         59045a99cac7827271cb41c65e590e09\
         da3275600c2f09b8367793a9aca3db71\
         cc30c58179ec3e87c14c01d5c1f3434f\
         1d87",
    );

    let (prk, okm) = hkdf_sha256(hmac_cypherhash, &salt, &ikm, &info, 82);
    let (ext_prk, ext_okm) = hkdf_sha256(hmac_external_sha256, &salt, &ikm, &info, 82);
    assert_eq!(prk, expected_prk);
    assert_eq!(okm, expected_okm);
    assert_eq!(prk, ext_prk);
    assert_eq!(okm, ext_okm);
}

#[test]
fn ietf_rfc_5869_hkdf_sha256_case_3_empty_salt_and_info() {
    let ikm = [0x0bu8; 22];
    let expected_prk =
        hex_to_digest("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
    let expected_okm = hex_to_vec(
        "8da4e775a563c18f715f802a063c5a31\
         b8a11f5c5ee1879ec3454e5f3c738d2d\
         9d201395faa4b61a96c8",
    );

    let (prk, okm) = hkdf_sha256(hmac_cypherhash, &[], &ikm, &[], 42);
    let (ext_prk, ext_okm) = hkdf_sha256(hmac_external_sha256, &[], &ikm, &[], 42);
    assert_eq!(prk, expected_prk);
    assert_eq!(okm, expected_okm);
    assert_eq!(prk, ext_prk);
    assert_eq!(okm, ext_okm);
}

#[test]
fn bitcoin_genesis_sha256d_and_bip0340_tagged_hash_vectors() {
    let genesis_header = hex_to_vec(
        "01000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a\
         29ab5f49\
         ffff001d\
         1dac2b7c",
    );
    assert_eq!(genesis_header.len(), 80);

    let first_pass = sha256(&genesis_header);
    assert_eq!(::sha256::digest(&genesis_header), digest_to_hex(&first_pass));

    let mut second_pass = sha256(&first_pass);
    assert_eq!(::sha256::digest(&first_pass[..]), digest_to_hex(&second_pass));

    second_pass.reverse();
    assert_eq!(
        digest_to_hex(&second_pass),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    );

    let tag_hash = sha256(b"BIP0340/challenge");
    assert_eq!(
        digest_to_hex(&tag_hash),
        "7bb52d7a9fef58323eb1bf7a407db382d2f3f2d81bb1224f49fe518f6d48d37c"
    );
    assert_eq!(::sha256::digest("BIP0340/challenge"), digest_to_hex(&tag_hash));

    let mut tag_prefix_hasher = Sha256::new();
    tag_prefix_hasher.update(&tag_hash);
    tag_prefix_hasher.update(&tag_hash);
    assert_eq!(tag_prefix_hasher.bytes_hashed(), 64);
    let bip340_midstate = tag_prefix_hasher.midstate();

    let payload = b"BIP-0340 Schnorr signature challenge payload";
    let from_mid = Sha256::from_midstate(bip340_midstate, 64)
        .chain_update(payload)
        .finalize();
    let mut full_input = Vec::new();
    full_input.extend_from_slice(&tag_hash);
    full_input.extend_from_slice(&tag_hash);
    full_input.extend_from_slice(payload);
    assert_eq!(from_mid, sha256(&full_input));
    assert_eq!(digest_to_hex(&from_mid), ::sha256::digest(&full_input));
}

#[test]
fn multi_gib_64bit_bit_length_encoding_vector() {
    let synthetic_midstate: [u32; 8] = [
        0x0123_4567, 0x89ab_cdef, 0xfedc_ba98, 0x7654_3210,
        0x0f1e_2d3c, 0x4b5a_6978, 0x8796_a5b4, 0xc3d2_e1f0,
    ];
    let prior_bytes: u64 = 5 * (1u64 << 30); // 5 GiB = 40 Gi-bits (`bit_len >> 32 == 10`)

    for tail_len in [0usize, 1, 55, 56, 60, 63] {
        let tail: Vec<u8> = (0..tail_len).map(|i| (i as u8).wrapping_mul(29) ^ 0xa5).collect();
        let got = Sha256::from_midstate(synthetic_midstate, prior_bytes)
            .chain_update(&tail)
            .finalize();

        let total_bits: u64 = (prior_bytes + tail_len as u64) * 8;
        assert!(total_bits > u32::MAX as u64);

        let mut manual_padded = tail.clone();
        manual_padded.push(0x80);
        while manual_padded.len() % BLOCK_SIZE != 56 {
            manual_padded.push(0x00);
        }
        manual_padded.extend_from_slice(&total_bits.to_be_bytes());

        let mut state = synthetic_midstate;
        let (blocks, rem) = manual_padded.as_chunks::<BLOCK_SIZE>();
        assert!(rem.is_empty());
        compress_blocks(&mut state, blocks);

        let mut expected = [0u8; DIGEST_SIZE];
        for (i, w) in state.iter().enumerate() {
            expected[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        assert_eq!(got, expected, ">4GiB bit_len encoding failed for tail_len={tail_len}");
    }

    let mut iv_state = IV;
    let mut one_block = [0u8; BLOCK_SIZE];
    one_block[0] = 0x80;
    compress_block(&mut iv_state, &one_block);
    let mut iv_digest = [0u8; DIGEST_SIZE];
    for (i, w) in iv_state.iter().enumerate() {
        iv_digest[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    assert_eq!(digest_to_hex(&iv_digest), ::sha256::digest(b""));
}
