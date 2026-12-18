use cypherhash::ripemd160::{
    BLOCK_SIZE, DIGEST_SIZE, IV, Ripemd160, compress_block, ripemd160,
};
use cypherhash::sha256::{Sha256, sha256};
use ripemd::Digest as _;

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
    hex_to_vec(hex).try_into().expect("20-byte RIPEMD-160 digest")
}

fn external_ripemd160(msg: &[u8]) -> [u8; DIGEST_SIZE] {
    ::ripemd::Ripemd160::digest(msg).into()
}

/// Verifies `msg` against an authoritative standard `expected_hex` digest across:
/// 1. `::ripemd::Ripemd160` (external `ripemd` dev-dependency crate)
/// 2. `cypherhash::ripemd160` (one-shot)
/// 3. `cypherhash::Ripemd160` (single-call streaming, prime/boundary chunks, and `finalize_reset`)
fn assert_standard_vector(label: &str, msg: &[u8], expected_hex: &str) {
    let expected = hex_to_digest(expected_hex);

    assert_eq!(
        external_ripemd160(msg),
        expected,
        "[{label}] external `ripemd` crate disagreed with standard vector (len={})",
        msg.len()
    );

    assert_eq!(
        ripemd160(msg),
        expected,
        "[{label}] one-shot ripemd160 mismatch (len={})",
        msg.len()
    );

    let mut single = Ripemd160::new();
    single.update(msg);
    assert_eq!(single.bytes_hashed(), msg.len() as u64);
    assert_eq!(
        single.finalize_reset(),
        expected,
        "[{label}] streaming finalize_reset mismatch (len={})",
        msg.len()
    );
    assert_eq!(single.bytes_hashed(), 0);

    for chunk_size in [1usize, 7, 20, 31, 55, 56, 63, 64, 65, 137] {
        let mut chunked = Ripemd160::default();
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

// Individual named standard-vector tests covering Dobbertin–Bosselaers–Preneel (AB-9601),
// ISO/IEC 10118-3, RustCrypto KAT vectors, Merkle-Damgård padding boundaries, and UTF-8 inputs.
standard_vector_tests! {
    rmd_vec_empty: (
        "ISO/IEC 10118-3 / AB-9601 empty string",
        b"",
        "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    ),
    rmd_vec_single_a: (
        "ISO/IEC 10118-3 / AB-9601 single 'a'",
        b"a",
        "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
    ),
    rmd_vec_abc: (
        "ISO/IEC 10118-3 / AB-9601 'abc'",
        b"abc",
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    ),
    rmd_vec_message_digest: (
        "ISO/IEC 10118-3 / AB-9601 'message digest'",
        b"message digest",
        "5d0689ef49d2fae572b881b123a85ffa21595f36"
    ),
    rmd_vec_lowercase_alphabet: (
        "ISO/IEC 10118-3 / AB-9601 a..z",
        b"abcdefghijklmnopqrstuvwxyz",
        "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
    ),
    rmd_vec_448bit_abcd_nopq: (
        "ISO/IEC 10118-3 / AB-9601 448-bit two-block pad",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b"
    ),
    rmd_vec_alphanumeric_62: (
        "ISO/IEC 10118-3 / AB-9601 A..Za..z0..9",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "b0e20b6e3116640286ed3a87a5713079b21f5189"
    ),
    rmd_vec_numeric_80: (
        "ISO/IEC 10118-3 / AB-9601 8 x '1234567890'",
        b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb"
    ),
    rmd_vec_quick_brown_fox: (
        "KAT quick brown fox (lazy dog)",
        b"The quick brown fox jumps over the lazy dog",
        "37f332f68db77bd9d7edd4969571ad671cf9dd3b"
    ),
    rmd_vec_quick_brown_cog: (
        "KAT quick brown fox (lazy cog, 1-char avalanche)",
        b"The quick brown fox jumps over the lazy cog",
        "132072df690933835eb8b6ad0b77e7b6f14acad7"
    ),
    rmd_vec_quick_brown_fox_period: (
        "quick brown fox with trailing period",
        b"The quick brown fox jumps over the lazy dog.",
        "fc850169b1f2ce72e3f8aa0aeb5ca87d6f8519c6"
    ),
    rmd_vec_hello: (
        "hello",
        b"hello",
        "108f07b8382412612c048d07d13f814118445acd"
    ),
    rmd_vec_hello_world: (
        "hello world",
        b"hello world",
        "98c615784ccb5fe5936fbc0cbe9dfdb408d92f0f"
    ),
    rmd_vec_hello_world_bang: (
        "RustCrypto doc vector 'Hello world!'",
        b"Hello world!",
        "7f772647d88750add82d8e1a7a3e5c0902a346a3"
    ),
    rmd_vec_fips_896bit: (
        "896-bit two-block message",
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "6f3fa39b6b503c384f919a49a7aa5c2c08bdfb45"
    ),
    rmd_vec_single_nul: (
        "single NUL byte 0x00",
        b"\x00",
        "c81b94933420221a7ac004a90242d8b1d3e5070d"
    ),
    rmd_vec_single_0x19: (
        "single 0x19 byte",
        b"\x19",
        "d6a48a35735abe16e18a307d38d5420515fde642"
    ),
    rmd_vec_single_0x80: (
        "single 0x80 padding-marker byte",
        b"\x80",
        "b436441e6bb882fe0a0fa0320cb2d97d96b4d1bc"
    ),
    rmd_vec_single_0xff: (
        "single 0xff byte",
        b"\xff",
        "2c0c45d3ecab80fe060e5f1d7057cd2f8de5e557"
    ),
    rmd_vec_nul_20: (
        "20 NUL bytes (160 zero bits)",
        &[0u8; 20],
        "5c00bd4aca04a9057c09b20b05f723f2e23deb65"
    ),
    rmd_vec_nul_32: (
        "32 NUL bytes (256 zero bits)",
        &[0u8; 32],
        "d1a70126ff7a149ca6f9b638db084480440ff842"
    ),
    rmd_vec_nul_55_max_one_block: (
        "55 NUL bytes (max 1-block padded payload)",
        &[0u8; 55],
        "e323d78db60afc7404def79abb82b8fb73591037"
    ),
    rmd_vec_nul_56_min_two_blocks: (
        "56 NUL bytes (min 2-block padded payload)",
        &[0u8; 56],
        "7724d7cdbbe24a75a58958d784e3a325ce0e9c7c"
    ),
    rmd_vec_nul_63: (
        "63 NUL bytes (1 byte shy of full block)",
        &[0u8; 63],
        "898ce0102e6090a253edde87bd6e025b7a6dad70"
    ),
    rmd_vec_nul_64_exact_block: (
        "64 NUL bytes (exact 1 full block + full padding block)",
        &[0u8; 64],
        "9b8ccc2f374ae313a914763cc9cdfb47bfe1c229"
    ),
    rmd_vec_nul_65: (
        "65 NUL bytes (1 full block + 1 byte)",
        &[0u8; 65],
        "ab3c66cd0a3f12b4f4faeb548a55160794fad706"
    ),
    rmd_vec_nul_119_max_two_blocks: (
        "119 NUL bytes (max 2-block padded payload)",
        &[0u8; 119],
        "acca99d26afd854a971929871b6632a28eceeb27"
    ),
    rmd_vec_nul_120_min_three_blocks: (
        "120 NUL bytes (min 3-block padded payload)",
        &[0u8; 120],
        "0adadc9282e710827d41f349b3e688efbc6c6512"
    ),
    rmd_vec_nul_127: (
        "127 NUL bytes (1 byte shy of 2 full blocks)",
        &[0u8; 127],
        "869b242118756440ae73cc65cc5797aedaf08f62"
    ),
    rmd_vec_nul_128_exact_two_blocks: (
        "128 NUL bytes (exact 2 full blocks + full padding block)",
        &[0u8; 128],
        "4300a157335cb7c9fc9423e011d7dd51090d093f"
    ),
    rmd_vec_0x80_55: (
        "55 x 0x80 bytes",
        &[0x80u8; 55],
        "e3d01752bd22bf488e6524304ac98b6ddfaecb3e"
    ),
    rmd_vec_0x80_56: (
        "56 x 0x80 bytes",
        &[0x80u8; 56],
        "e90aeecd02190cf7114b28abe0116aad569f7582"
    ),
    rmd_vec_0x80_63: (
        "63 x 0x80 bytes",
        &[0x80u8; 63],
        "3305c6230e035d54b032e56dc2ad26b4f5a7c77e"
    ),
    rmd_vec_0x80_64: (
        "64 x 0x80 bytes",
        &[0x80u8; 64],
        "706633af6230c04d82acd354ea125308c5a6b56e"
    ),
    rmd_vec_0xff_55: (
        "55 x 0xff bytes",
        &[0xffu8; 55],
        "a560c8dbb70aad6cd0ce1ed384c7ff082b3884db"
    ),
    rmd_vec_0xff_56: (
        "56 x 0xff bytes",
        &[0xffu8; 56],
        "b888a516b45bc0515145e2326918b5e38fb8bb71"
    ),
    rmd_vec_0xff_63: (
        "63 x 0xff bytes",
        &[0xffu8; 63],
        "97c302ab550e5169e1a845ebe97e46dcb466db4c"
    ),
    rmd_vec_0xff_64: (
        "64 x 0xff bytes",
        &[0xffu8; 64],
        "8f84cbb3ef603413397da31ede727e106de64a49"
    ),
    rmd_vec_ascii_55_hex: (
        "55-byte hex ASCII boundary",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456",
        "f4970fcb3ac18f935bfa8178c663c2d33dd9e515"
    ),
    rmd_vec_ascii_64_hex: (
        "64-byte hex ASCII boundary",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "6de80618aee1dfe6ab7c7df308aa2d4e9cbe3e46"
    ),
    rmd_vec_german_pangram: (
        "German ISO/DIN pangram",
        b"Franz jagt im komplett verwahrlosten Taxi quer durch Bayern",
        "f0d71163bf85f3bfe208002d9a6b15999787e810"
    ),
    rmd_vec_utf8_pi: (
        "UTF-8 Greek pi",
        "π".as_bytes(),
        "79fe7effcb519dd4fc89ee4e5484f885db9fed53"
    ),
}

fn hmac_ripemd160(key: &[u8], data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed_key = ripemd160(key);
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

    let inner = Ripemd160::new()
        .chain_update(&ipad)
        .chain_update(data)
        .finalize();
    Ripemd160::new()
        .chain_update(&opad)
        .chain_update(&inner)
        .finalize()
}

fn hmac_ripemd160_external(key: &[u8], data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed_key = external_ripemd160(key);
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

    let mut inner_h = ::ripemd::Ripemd160::new();
    inner_h.update(ipad);
    inner_h.update(data);
    let inner: [u8; DIGEST_SIZE] = inner_h.finalize().into();

    let mut outer_h = ::ripemd::Ripemd160::new();
    outer_h.update(opad);
    outer_h.update(inner);
    outer_h.finalize().into()
}

/// Official IETF RFC 2286 §2 Test Cases 1..=7 for `HMAC-RIPEMD160`, including 96-bit truncation
/// (Case 5) and `> 64`-byte keys hashed down to 20 bytes before key padding (Cases 6 and 7).
#[test]
fn ietf_rfc_2286_hmac_ripemd160_all_7_test_cases() {
    let cases: &[(&[u8], &[u8], &str)] = &[
        (
            &[0x0bu8; 20],
            b"Hi There",
            "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "dda6c0213a485a9e24f4742064a7f033b43c4069",
        ),
        (
            &[0xaau8; 20],
            &[0xddu8; 50],
            "b0b105360de759960ab4f35298e116e295d8e7c1",
        ),
        (
            &hex_to_vec("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            &[0xcdu8; 50],
            "d5ca862f4d21d5e610e18b4cf1beb97a4365ecf4",
        ),
        (
            &[0x0cu8; 20],
            b"Test With Truncation",
            "7619693978f91d90539ae786500ff3d8e0518e39",
        ),
        (
            &[0xaau8; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "6466ca07ac5eac29e1bd523e5ada7605b791fd8b",
        ),
        (
            &[0xaau8; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
            "69ea60798d71616cce5fd0871e23754cd75d5a0a",
        ),
    ];

    for (idx, &(key, data, expected_hex)) in cases.iter().enumerate() {
        let expected = hex_to_digest(expected_hex);
        let mac = hmac_ripemd160(key, data);
        assert_eq!(mac, expected, "RFC 2286 Case {} failed", idx + 1);
        assert_eq!(mac, hmac_ripemd160_external(key, data));

        if idx + 1 == 5 {
            assert_eq!(
                &mac[..12],
                hex_to_vec("7619693978f91d90539ae786").as_slice(),
                "RFC 2286 Case 5 digest-96 mismatch"
            );
        }
    }
}

/// Official Antoon Bosselaers (KU Leuven) `HMAC-RIPEMD-160` reference vectors across both
/// 20-byte test keys and all 9 standard messages (including 1,000,000 `'a'` bytes = 18 vectors).
#[test]
fn bosselaers_ku_leuven_hmac_ripemd160_all_18_vectors() {
    let key1 = hex_to_vec("00112233445566778899aabbccddeeff01234567");
    let key2 = hex_to_vec("0123456789abcdeffedcba987654321000112233");
    let million_a = vec![b'a'; 1_000_000];

    let vectors: &[(&[u8], &str, &str)] = &[
        (
            b"",
            "cf387677bfda8483e63b57e06c3b5ecd8b7fc055",
            "fe69a66c7423eea9c8fa2eff8d9dafb4f17a62f5",
        ),
        (
            b"a",
            "0d351d71b78e36dbb7391c810a0d2b6240ddbafc",
            "85743e899bc82dbfa36faaa7a25b7cfd372432cd",
        ),
        (
            b"abc",
            "f7ef288cb1bbcc6160d76507e0a3bbf712fb67d6",
            "6e4afd501fa6b4a1823ca3b10bd9aa0ba97ba182",
        ),
        (
            b"message digest",
            "f83662cc8d339c227e600fcd636c57d2571b1c34",
            "2e066e624badb76a184c8f90fba053330e650e92",
        ),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "843d1c4eb880ac8ac0c9c95696507957d0155ddb",
            "07e942aa4e3cd7c04dedc1d46e2e8cc4c741b3d9",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "60f5ef198a2dd5745545c1f0c47aa3fb5776f881",
            "b6582318ddcfb67a53a67d676b8ad869aded629a",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "e49c136a9e5627e0681b808a3b97e6a6e661ae79",
            "f1be3ee877703140d34f97ea1ab3a07c141333e2",
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "31be3cc98cee37b79b0619e3e1c2be4f1aa56e6c",
            "85f164703e61a63131be7e45958e0794123904f9",
        ),
        (
            million_a.as_slice(),
            "c2aa88c6405658dc225e485488371fb2433fa735",
            "82a504a002ba6e6c67f3cd67cedb66dc169bab7a",
        ),
    ];

    for (i, &(msg, exp_k1, exp_k2)) in vectors.iter().enumerate() {
        assert_eq!(hmac_ripemd160(&key1, msg), hex_to_digest(exp_k1), "key1 vec {i}");
        assert_eq!(hmac_ripemd160(&key2, msg), hex_to_digest(exp_k2), "key2 vec {i}");
    }
}

/// Official Antoon Bosselaers PKCS#1 v2.0 `EME-OAEP` (`MGF1-RIPEMD-160`) vector.
#[test]
fn bosselaers_pkcs1_oaep_mgf1_ripemd160_vector() {
    fn mgf1_ripemd160(seed: &[u8], out_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_len + DIGEST_SIZE);
        let mut counter = 0u32;
        while out.len() < out_len {
            let block = Ripemd160::new()
                .chain_update(seed)
                .chain_update(&counter.to_be_bytes())
                .finalize();
            out.extend_from_slice(&block);
            counter += 1;
        }
        out.truncate(out_len);
        out
    }

    let msg = hex_to_vec("54859b342c49ea2a");
    let seed = hex_to_vec("aafd12f659cae63489b479e5076ddec2f06cb58f");
    let em_len = 63usize;
    let p_hash = ripemd160(b"");

    let mut db = Vec::with_capacity(em_len - DIGEST_SIZE);
    db.extend_from_slice(&p_hash);
    db.resize(em_len - DIGEST_SIZE - msg.len() - 1, 0u8);
    db.push(0x01);
    db.extend_from_slice(&msg);

    let db_mask = mgf1_ripemd160(&seed, em_len - DIGEST_SIZE);
    let masked_db: Vec<u8> = db.iter().zip(&db_mask).map(|(a, b)| a ^ b).collect();
    let seed_mask = mgf1_ripemd160(&masked_db, DIGEST_SIZE);
    let masked_seed: Vec<u8> = seed.iter().zip(&seed_mask).map(|(a, b)| a ^ b).collect();

    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);

    let expected = hex_to_vec(
        "7dcfd33b1ca1107625a3fbd99075e7c8adc134bf3f5c201b7ad3e8b3ede0b481\
         36002dd2ec034f04cda492db86973642dd59f018b0908a6504b4f845be3236",
    );
    assert_eq!(em, expected);
}

/// Official Bitcoin `HASH160(x) = RIPEMD160(SHA256(x))` vectors exercising `cypherhash::sha256`
/// composed with `cypherhash::ripemd160` across Genesis coinbase, secp256k1 `G`, and BIP-0032.
#[test]
fn bitcoin_hash160_genesis_bip32_and_bip141_vectors() {
    fn hash160(data: &[u8]) -> [u8; DIGEST_SIZE] {
        let sha = sha256(data);
        let rmd = ripemd160(&sha);

        let mut sha_stream = Sha256::new();
        for chunk in data.chunks(17) {
            sha_stream.update(chunk);
        }
        let rmd_stream = Ripemd160::new()
            .chain_update(&sha_stream.finalize())
            .finalize();
        assert_eq!(rmd, rmd_stream);
        assert_eq!(rmd, external_ripemd160(&sha));
        rmd
    }

    // 1. Satoshi Nakamoto's Genesis block (block 0) 65-byte uncompressed public key
    //    -> P2PKH 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    let genesis_pubkey = hex_to_vec(
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb6\
         49f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
    );
    assert_eq!(
        hash160(&genesis_pubkey),
        hex_to_digest("62e907b15cbf27d5425399ebf6f0fb50ebb88f18")
    );

    // 2. BIP-0141 / BIP-0173 compressed secp256k1 generator point G
    //    -> bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
    let secp256k1_g_compressed =
        hex_to_vec("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    assert_eq!(
        hash160(&secp256k1_g_compressed),
        hex_to_digest("751e76e8199196d454941c45d1b3a323f1433bd6")
    );

    // 3. Uncompressed secp256k1 generator point G
    let secp256k1_g_uncompressed = hex_to_vec(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
         483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    assert_eq!(
        hash160(&secp256k1_g_uncompressed),
        hex_to_digest("91b24bf9f5288532960ac687abb035127b1d28a5")
    );

    // 4. BIP-0032 Test Vector 1 master public key (m) -> key fingerprint 3442193e
    let bip32_tv1_m_pub =
        hex_to_vec("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2");
    let bip32_tv1_m_id = hash160(&bip32_tv1_m_pub);
    assert_eq!(
        &bip32_tv1_m_id[..4],
        &[0x34, 0x42, 0x19, 0x3e],
        "BIP-0032 TV1 master fingerprint mismatch"
    );

    // 5. BIP-0032 Test Vector 1 child m/0H public key -> fingerprint 5c1bd648
    let bip32_tv1_m0h_pub =
        hex_to_vec("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56");
    let bip32_tv1_m0h_id = hash160(&bip32_tv1_m0h_pub);
    assert_eq!(
        &bip32_tv1_m0h_id[..4],
        &[0x5c, 0x1b, 0xd6, 0x48],
        "BIP-0032 TV1 m/0H fingerprint mismatch"
    );
}

/// Verifies 64-bit little-endian bit-length encoding when `bytes_hashed > 2^32 / 8` (`> 512 MiB`
/// and `> 4 GiB`), ensuring the upper 32 bits of `bit_len` are placed in `block[60..64]`.
#[test]
fn large_64bit_little_endian_bit_length_encoding_over_4gib() {
    let prefix_bytes: u64 = (5u64 << 30) & !63u64; // 5 GiB aligned to 64 bytes
    let tail = b"cypherhash-ripemd160-64bit-len-tail"; // 35 bytes (< 56)

    let mut resumed = Ripemd160::from_midstate(IV, prefix_bytes);
    resumed.update(tail);
    assert_eq!(resumed.bytes_hashed(), prefix_bytes + tail.len() as u64);
    let actual = resumed.finalize();

    // Manually construct the exact final block with 64-bit little-endian bit length
    let total_bits = (prefix_bytes + tail.len() as u64) * 8;
    assert!(total_bits > u32::MAX as u64);
    let mut manual_block = [0u8; BLOCK_SIZE];
    manual_block[..tail.len()].copy_from_slice(tail);
    manual_block[tail.len()] = 0x80;
    manual_block[56..64].copy_from_slice(&total_bits.to_le_bytes());

    let mut state = IV;
    compress_block(&mut state, &manual_block);
    let mut expected = [0u8; DIGEST_SIZE];
    for (i, w) in state.iter().enumerate() {
        expected[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    assert_eq!(actual, expected);
}
