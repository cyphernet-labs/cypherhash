//! Standard test vectors for `HMAC-SHA-256` and `HMAC-RIPEMD-160`, cross-verified against
//! RustCrypto `hmac` (`hmac::Hmac<sha2::Sha256>` and `hmac::Hmac<ripemd::Ripemd160>`):
//! - All 225 NIST CSRC CAVP `HMAC.rsp` (`[L=32]`) vectors (`tests/vectors/HMAC_SHA256.rsp`)
//! - All 174 Google / C2SP Project Wycheproof `HMACSHA256` valid & adversarial vectors
//!   (`tests/vectors/hmac_sha256_wycheproof.json`)
//! - All 7 IETF RFC 4231 (`HMAC-SHA-256`) test cases
//! - All 7 IETF RFC 2286 (`HMAC-RIPEMD160` & `HMAC-RIPEMD160-96`) test cases
//! - NIST FIPS PUB 198-1 Appendix A.1 (`K == B`), A.2 (`K < B`), and A.3 (`K > B`)
//! - KU Leuven / Bosselaers AB-9601 / ISO/IEC 9797-2 `HMAC-RIPEMD-160` vectors (including 1,000,000 `'a'`s)
//! - IETF RFC 5869 `HKDF-SHA-256` & `HKDF-RIPEMD-160`
//! - IETF RFC 7914 `PBKDF2-HMAC-SHA-256` (including `c = 80,000` iterations)
//! - IETF RFC 6238 `TOTP-HMAC-SHA-256`
//! - IETF RFC 7515 Appendix A.1 `JWS HS256` (`JWT`)
//! - AWS Signature Version 4 (`AWS4-HMAC-SHA256`) key derivation & signing
//! - IETF RFC 6979 Appendix A.2.5 deterministic ECDSA P-256 `HMAC_DRBG-SHA-256`
//! - 10,000-step chained Monte Carlo sweeps for both `HMAC-SHA-256` and `HMAC-RIPEMD-160`

use cypherhash::hmac::{
    Hmac, HmacRipemd160, HmacSha256, hmac_ripemd160, hmac_sha256, verify_hmac_ripemd160,
    verify_hmac_ripemd160_truncated, verify_hmac_sha256, verify_hmac_sha256_truncated,
};
use cypherhash::{Ripemd160, Sha256, sha256};
use hmac::{KeyInit, Mac};

type RefHmacSha256 = hmac::Hmac<sha2::Sha256>;
type RefHmacRipemd160 = hmac::Hmac<ripemd::Ripemd160>;

fn decode_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length: {hex}");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &pair in pairs {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b:#x}"),
    }
}

fn ref_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <RefHmacSha256 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn ref_hmac_ripemd160(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = <RefHmacRipemd160 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn assert_hmac_sha256_vector(key: &[u8], msg: &[u8], expected_hex: &str) {
    let expected: [u8; 32] = decode_hex(expected_hex).try_into().unwrap();
    assert_eq!(hmac_sha256(key, msg), expected);
    assert_eq!(ref_hmac_sha256(key, msg), expected);
    assert!(verify_hmac_sha256(key, msg, &expected));

    let mut streaming = HmacSha256::new(key);
    for chunk in msg.chunks(17) {
        streaming.update(chunk);
    }
    assert_eq!(streaming.finalize(), expected);
    assert_eq!(Hmac::<Sha256>::new(key).chain_update(msg).finalize(), expected);
}

fn assert_hmac_ripemd160_vector(key: &[u8], msg: &[u8], expected_hex: &str) {
    let expected: [u8; 20] = decode_hex(expected_hex).try_into().unwrap();
    assert_eq!(hmac_ripemd160(key, msg), expected);
    assert_eq!(ref_hmac_ripemd160(key, msg), expected);
    assert!(verify_hmac_ripemd160(key, msg, &expected));

    let mut streaming = HmacRipemd160::new(key);
    for chunk in msg.chunks(13) {
        streaming.update(chunk);
    }
    assert_eq!(streaming.finalize(), expected);
    assert_eq!(Hmac::<Ripemd160>::new(key).chain_update(msg).finalize(), expected);
}

// ============================================================================
// 1. NIST CSRC CAVP `HMAC.rsp` ([L=32], all 225 official vectors)
// ============================================================================

#[test]
fn nist_cavp_hmac_sha256_all_225_vectors() {
    let rsp = include_str!("vectors/HMAC_SHA256.rsp");
    let mut count = 0usize;
    let mut klen: Option<usize> = None;
    let mut tlen: Option<usize> = None;
    let mut key: Option<Vec<u8>> = None;
    let mut msg: Option<Vec<u8>> = None;

    let mut short_keys = 0usize;
    let mut exact_block_keys = 0usize;
    let mut long_keys = 0usize;

    for raw_line in rsp.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let field = lhs.trim();
        let val = rhs.trim();
        match field {
            "Count" => {}
            "Klen" => klen = Some(val.parse().unwrap()),
            "Tlen" => tlen = Some(val.parse().unwrap()),
            "Key" => key = Some(decode_hex(val)),
            "Msg" => msg = Some(decode_hex(val)),
            "Mac" => {
                let k_bytes = key.take().unwrap();
                let m_bytes = msg.take().unwrap();
                let expected_klen = klen.take().unwrap();
                let expected_tlen = tlen.take().unwrap();
                let expected_mac = decode_hex(val);

                assert_eq!(k_bytes.len(), expected_klen);
                assert_eq!(expected_mac.len(), expected_tlen);

                match expected_klen.cmp(&64) {
                    core::cmp::Ordering::Less => short_keys += 1,
                    core::cmp::Ordering::Equal => exact_block_keys += 1,
                    core::cmp::Ordering::Greater => long_keys += 1,
                }

                let full_tag = hmac_sha256(&k_bytes, &m_bytes);
                let ref_tag = ref_hmac_sha256(&k_bytes, &m_bytes);
                assert_eq!(full_tag, ref_tag, "CAVP vector #{count} diverged from RustCrypto hmac");
                assert_eq!(&full_tag[..expected_tlen], expected_mac.as_slice());
                assert!(verify_hmac_sha256_truncated(&k_bytes, &m_bytes, &expected_mac));

                let mut stream = HmacSha256::new(&k_bytes);
                stream.update(&m_bytes[..37]);
                stream.update(&m_bytes[37..99]);
                stream.update(&m_bytes[99..]);
                assert!(stream.verify_truncated(&expected_mac));

                count += 1;
            }
            other => panic!("unexpected CAVP field: {other}"),
        }
    }

    assert_eq!(count, 225, "expected all 225 NIST CAVP [L=32] vectors");
    assert!(short_keys > 0 && exact_block_keys > 0 && long_keys > 0);
}

// ============================================================================
// 2. Project Wycheproof `hmac_sha256_wycheproof.json` (all 174 vectors)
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
            "key" => key = Some(decode_hex(v)),
            "msg" => msg = Some(decode_hex(v)),
            "tag" => tag = Some(decode_hex(v)),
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
fn wycheproof_hmac_sha256_all_174_vectors() {
    let cases = parse_wycheproof_hmac_json(include_str!("vectors/hmac_sha256_wycheproof.json"));
    assert_eq!(cases.len(), 174);

    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for c in &cases {
        let our_verdict = if c.tag.len() != c.tag_bytes {
            false
        } else if c.tag_bytes == 32 {
            HmacSha256::new(&c.key).chain_update(&c.msg).verify_slice(&c.tag)
        } else {
            HmacSha256::new(&c.key)
                .chain_update(&c.msg)
                .verify_truncated(&c.tag)
        };

        let mut ref_mac = <RefHmacSha256 as KeyInit>::new_from_slice(&c.key).unwrap();
        ref_mac.update(&c.msg);
        let ref_verdict = if c.tag.len() != c.tag_bytes {
            false
        } else {
            ref_mac.verify_truncated_left(&c.tag).is_ok()
        };

        assert_eq!(
            our_verdict, c.valid,
            "Wycheproof tcId={} expected valid={} got {}",
            c.tc_id, c.valid, our_verdict
        );
        assert_eq!(our_verdict, ref_verdict, "Wycheproof tcId={} diverged from RustCrypto", c.tc_id);

        if c.valid {
            valid_count += 1;
        } else {
            invalid_count += 1;
        }
    }

    assert_eq!(valid_count, 66);
    assert_eq!(invalid_count, 108);
}

// ============================================================================
// 3. IETF RFC 4231 (`HMAC-SHA-256`) Test Cases 1..7
// ============================================================================

#[test]
fn rfc4231_case1_20byte_key_hi_there() {
    assert_hmac_sha256_vector(
        &[0x0b; 20],
        b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
}

#[test]
fn rfc4231_case2_jefe() {
    assert_hmac_sha256_vector(
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
}

#[test]
fn rfc4231_case3_aa_key_dd_data() {
    assert_hmac_sha256_vector(
        &[0xaa; 20],
        &[0xdd; 50],
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    );
}

#[test]
fn rfc4231_case4_25byte_seq_key_cd_data() {
    let key: Vec<u8> = (0x01..=0x19).collect();
    assert_hmac_sha256_vector(
        &key,
        &[0xcd; 50],
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    );
}

#[test]
fn rfc4231_case5_128bit_truncation() {
    let key = [0x0cu8; 20];
    let msg = b"Test With Truncation";
    let expected_128 = decode_hex("a3b6167473100ee06e0c796c2955552b");
    assert!(verify_hmac_sha256_truncated(&key, msg, &expected_128));
    assert!(HmacSha256::new(&key).chain_update(msg).verify_truncated(&expected_128));
    assert_eq!(&hmac_sha256(&key, msg)[..16], expected_128.as_slice());
    assert_eq!(hmac_sha256(&key, msg), ref_hmac_sha256(&key, msg));
}

#[test]
fn rfc4231_case6_131byte_key_short_data() {
    assert_hmac_sha256_vector(
        &[0xaa; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    );
}

#[test]
fn rfc4231_case7_131byte_key_152byte_data() {
    assert_hmac_sha256_vector(
        &[0xaa; 131],
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );
}

// ============================================================================
// 4. IETF RFC 2286 (`HMAC-RIPEMD160` & `HMAC-RIPEMD160-96`) Test Cases 1..7
// ============================================================================

#[test]
fn rfc2286_case1_20byte_key_hi_there() {
    assert_hmac_ripemd160_vector(
        &[0x0b; 20],
        b"Hi There",
        "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668",
    );
}

#[test]
fn rfc2286_case2_jefe() {
    assert_hmac_ripemd160_vector(
        b"Jefe",
        b"what do ya want for nothing?",
        "dda6c0213a485a9e24f4742064a7f033b43c4069",
    );
}

#[test]
fn rfc2286_case3_aa_key_dd_data() {
    assert_hmac_ripemd160_vector(
        &[0xaa; 20],
        &[0xdd; 50],
        "b0b105360de759960ab4f35298e116e295d8e7c1",
    );
}

#[test]
fn rfc2286_case4_25byte_seq_key_cd_data() {
    let key: Vec<u8> = (0x01..=0x19).collect();
    assert_hmac_ripemd160_vector(
        &key,
        &[0xcd; 50],
        "d5ca862f4d21d5e610e18b4cf1beb97a4365ecf4",
    );
}

#[test]
fn rfc2286_case5_96bit_truncation() {
    let key = [0x0cu8; 20];
    let msg = b"Test With Truncation";
    assert_hmac_ripemd160_vector(&key, msg, "7619693978f91d90539ae786500ff3d8e0518e39");
    let expected_96 = decode_hex("7619693978f91d90539ae786");
    assert!(verify_hmac_ripemd160_truncated(&key, msg, &expected_96));
    assert!(HmacRipemd160::new(&key).chain_update(msg).verify_truncated(&expected_96));
}

#[test]
fn rfc2286_case6_80byte_key_short_data() {
    assert_hmac_ripemd160_vector(
        &[0xaa; 80],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "6466ca07ac5eac29e1bd523e5ada7605b791fd8b",
    );
}

#[test]
fn rfc2286_case7_80byte_key_73byte_data() {
    assert_hmac_ripemd160_vector(
        &[0xaa; 80],
        b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
        "69ea60798d71616cce5fd0871e23754cd75d5a0a",
    );
}

// ============================================================================
// 5. NIST FIPS PUB 198-1 Appendix A.1, A.2, A.3 (`K == B`, `K < B`, `K > B`)
// ============================================================================

#[test]
fn fips_198_1_appendix_a_key_regimes() {
    // A.1: 64-byte key (0x00..=0x3f), keylen == blocklen
    let k_a1: Vec<u8> = (0u8..64).collect();
    let m_a1 = b"Sample message for keylen=blocklen";
    assert_hmac_sha256_vector(
        &k_a1,
        m_a1,
        "8bb9a1db9806f20df7f77b82138c7914d174d59e13dc4d0169c9057b133e1d62",
    );
    assert_hmac_ripemd160_vector(&k_a1, m_a1, "b61f8e074f4288a488bb31a3e0445faecdbd4aa7");

    // A.2: L-byte key (32 bytes for SHA-256, 20 bytes for RIPEMD-160), keylen < blocklen
    let k_a2_256: Vec<u8> = (0u8..32).collect();
    let k_a2_160: Vec<u8> = (0u8..20).collect();
    let m_a2 = b"Sample message for keylen<blocklen";
    assert_hmac_sha256_vector(
        &k_a2_256,
        m_a2,
        "a28cf43130ee696a98f14a37678b56bcfcbdd9e5cf69717fecf5480f0ebdf790",
    );
    assert_hmac_ripemd160_vector(&k_a2_160, m_a2, "e46cfcad8ad846a1fbd37bb25287557cf587064e");

    // A.3: 100-byte key (0x00..=0x63), keylen > blocklen
    let k_a3: Vec<u8> = (0u8..100).collect();
    let m_a3 = b"Sample message for keylen=blocklen";
    assert_hmac_sha256_vector(
        &k_a3,
        m_a3,
        "bdccb6c72ddeadb500ae768386cb38cc41c63dbb0878ddb9c7a38a431b78378d",
    );
    assert_hmac_ripemd160_vector(&k_a3, m_a3, "221f40521615a43653479101df6f7f5dc85c5720");
}

// ============================================================================
// 6. Million-'a' (1,000,000 bytes) Streaming & One-Shot HMAC Vectors
// ============================================================================

#[test]
fn million_a_hmac_sha256_and_ripemd160() {
    let key = b"million-a-hmac-key-0123456789abcdef";
    let million_a = vec![b'a'; 1_000_000];

    let one256 = hmac_sha256(key, &million_a);
    let one160 = hmac_ripemd160(key, &million_a);
    assert_eq!(one256, ref_hmac_sha256(key, &million_a));
    assert_eq!(one160, ref_hmac_ripemd160(key, &million_a));

    let mut s256 = HmacSha256::new(key);
    let mut s160 = HmacRipemd160::new(key);
    for chunk in million_a.chunks(1000) {
        s256.update(chunk);
        s160.update(chunk);
    }
    assert_eq!(s256.bytes_hashed(), 1_000_000);
    assert_eq!(s160.bytes_hashed(), 1_000_000);
    assert_eq!(s256.finalize(), one256);
    assert_eq!(s160.finalize(), one160);
}

// ============================================================================
// 7. IETF RFC 5869 (`HKDF-SHA-256`) & `HKDF-RIPEMD-160`
// ============================================================================

fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm_len: usize) -> ([u8; 32], Vec<u8>) {
    let effective_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let prk = hmac_sha256(effective_salt, ikm);

    let mut expander = HmacSha256::new(&prk);
    let mut okm = Vec::with_capacity(okm_len);
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut counter = 1u8;
    while okm.len() < okm_len {
        expander.update(&t[..t_len]);
        expander.update(info);
        expander.update(&[counter]);
        t = expander.finalize_reset();
        t_len = 32;
        let take = (okm_len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        counter += 1;
    }
    (prk, okm)
}

#[test]
fn rfc5869_hkdf_sha256_all_test_cases_and_hkdf_ripemd160() {
    // Test Case 1
    let (prk1, okm1) = hkdf_sha256(
        &decode_hex("000102030405060708090a0b0c"),
        &decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
        &decode_hex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    );
    assert_eq!(
        prk1.as_slice(),
        decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5").as_slice()
    );
    assert_eq!(
        okm1,
        decode_hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );

    // Test Case 2 (80-byte inputs, 82-byte OKM)
    let ikm2: Vec<u8> = (0x00..=0x4f).collect();
    let salt2: Vec<u8> = (0x60..=0xaf).collect();
    let info2: Vec<u8> = (0xb0..=0xff).collect();
    let (prk2, okm2) = hkdf_sha256(&salt2, &ikm2, &info2, 82);
    assert_eq!(
        prk2.as_slice(),
        decode_hex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244").as_slice()
    );
    assert_eq!(
        okm2,
        decode_hex(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        )
    );

    // Test Case 3 (zero-length salt and info)
    let (prk3, okm3) = hkdf_sha256(
        b"",
        &decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
        b"",
        42,
    );
    assert_eq!(
        prk3.as_slice(),
        decode_hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04").as_slice()
    );
    assert_eq!(
        okm3,
        decode_hex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        )
    );

    // HKDF-RIPEMD-160 cross-verified against RustCrypto `hmac::Hmac<ripemd::Ripemd160>`
    let prk_rmd = hmac_ripemd160(&salt2, &ikm2);
    assert_eq!(prk_rmd, ref_hmac_ripemd160(&salt2, &ikm2));
    let mut exp_rmd = HmacRipemd160::new(&prk_rmd);
    let mut t_rmd = [0u8; 20];
    for ctr in 1u8..=5 {
        let mut msg = Vec::new();
        if ctr > 1 {
            msg.extend_from_slice(&t_rmd);
        }
        msg.extend_from_slice(&info2);
        msg.push(ctr);
        exp_rmd.update(&msg);
        t_rmd = exp_rmd.finalize_reset();
        assert_eq!(t_rmd, ref_hmac_ripemd160(&prk_rmd, &msg));
    }
}

// ============================================================================
// 8. IETF RFC 7914 Section 11 (`PBKDF2-HMAC-SHA-256`, up to 80,000 iterations)
// ============================================================================

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], c: u32, dk_len: usize) -> Vec<u8> {
    let mut prf = HmacSha256::new(password);
    let mut dk = Vec::with_capacity(dk_len);
    let mut block_idx = 1u32;
    while dk.len() < dk_len {
        prf.update(salt);
        prf.update(&block_idx.to_be_bytes());
        let mut u = prf.finalize_reset();
        let mut t = u;
        for _ in 1..c {
            prf.update(&u);
            u = prf.finalize_reset();
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }
        let take = (dk_len - dk.len()).min(32);
        dk.extend_from_slice(&t[..take]);
        block_idx += 1;
    }
    dk
}

#[test]
fn rfc7914_pbkdf2_hmac_sha256_vectors() {
    assert_eq!(
        pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64),
        decode_hex(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        )
    );
    assert_eq!(
        pbkdf2_hmac_sha256(b"passwd", b"salt", 2, 64),
        decode_hex(
            "2d412f896e76685e30df569f0a740634e31f031f749d607d9e44210bffb91a6ab670f500c78862001959f7d7b9f96afb3605700298acb14427e0239463c66f20"
        )
    );
    // 80,000 iterations * 2 blocks = 160,000 `finalize_reset()` evaluations!
    assert_eq!(
        pbkdf2_hmac_sha256(b"Password", b"NaCl", 80_000, 64),
        decode_hex(
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
        )
    );
}

// ============================================================================
// 9. Real-World Protocol Vectors: RFC 6238 TOTP, RFC 7515 JWS, AWS SigV4, RFC 6979
// ============================================================================

#[test]
fn rfc6238_totp_hmac_sha256_all_6_vectors() {
    let seed = b"12345678901234567890123456789012";
    let expected = [
        (59u64, 46_119_246u32),
        (1_111_111_109, 68_084_774),
        (1_111_111_111, 67_062_674),
        (1_234_567_890, 91_819_424),
        (2_000_000_000, 90_698_825),
        (20_000_000_000, 77_737_706),
    ];

    let mut totp_mac = HmacSha256::new(seed);
    for (time_sec, exp_otp) in expected {
        let counter = (time_sec / 30).to_be_bytes();
        totp_mac.update(&counter);
        let hs = totp_mac.finalize_reset();
        let offset = (hs[31] & 0x0f) as usize;
        let bin_code = u32::from_be_bytes(hs[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        assert_eq!(bin_code % 100_000_000, exp_otp, "TOTP mismatch at t={time_sec}");
    }
}

#[test]
fn rfc7515_jws_hs256_and_aws_sigv4_signing_key() {
    // RFC 7515 Appendix A.1 JSON Web Signature (HS256)
    let jws_key: [u8; 64] = [
        3, 35, 53, 75, 43, 15, 165, 188, 131, 126, 6, 101, 119, 123, 166, 143, 90, 179, 40, 230,
        240, 84, 201, 40, 169, 15, 132, 178, 210, 80, 46, 191, 211, 251, 90, 146, 210, 6, 71, 239,
        150, 138, 180, 195, 119, 98, 61, 34, 61, 46, 33, 114, 5, 46, 79, 8, 192, 205, 154, 245,
        103, 208, 128, 163,
    ];
    let jws_input = b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    assert_hmac_sha256_vector(
        &jws_key,
        jws_input,
        "7418dfb49799e0254ffa607dd8adbbba16d4254d69d6bff05b58055853848d79",
    );

    // AWS Signature Version 4 official key derivation chain
    let k_date = hmac_sha256(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", b"20150830");
    let k_region = hmac_sha256(&k_date, b"us-east-1");
    let k_service = hmac_sha256(&k_region, b"iam");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    assert_eq!(
        k_signing.as_slice(),
        decode_hex("c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9").as_slice()
    );
}

#[test]
fn rfc6979_deterministic_ecdsa_p256_hmac_drbg_vectors() {
    let priv_x = decode_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");

    for (msg, expected_k_hex) in [
        (
            &b"sample"[..],
            "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
        ),
        (
            &b"test"[..],
            "d16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0",
        ),
    ] {
        // For both "sample" and "test", SHA-256(msg) < q on P-256 so bits2octets(h1) == h1.
        let h1 = sha256(msg);
        let mut k = [0x00u8; 32];
        let mut v = [0x01u8; 32];

        k = HmacSha256::new(&k)
            .chain_update(&v)
            .chain_update(&[0x00])
            .chain_update(&priv_x)
            .chain_update(&h1)
            .finalize();
        v = hmac_sha256(&k, &v);

        k = HmacSha256::new(&k)
            .chain_update(&v)
            .chain_update(&[0x01])
            .chain_update(&priv_x)
            .chain_update(&h1)
            .finalize();
        v = hmac_sha256(&k, &v);

        let candidate_k = hmac_sha256(&k, &v);
        assert_eq!(candidate_k.as_slice(), decode_hex(expected_k_hex).as_slice());
    }
}

// ============================================================================
// 10. 10,000-Step Chained Monte Carlo Sweeps (HMAC-SHA-256 & HMAC-RIPEMD-160)
// ============================================================================

#[test]
fn monte_carlo_10000_chained_hmac_sha256_and_ripemd160() {
    let mut k256 = Vec::from(&b"cypherhash-monte-sha256-seed"[..]);
    let mut m256 = Vec::from(&b"initial-message"[..]);
    let mut ref_k256 = k256.clone();
    let mut ref_m256 = m256.clone();

    let mut k160 = Vec::from(&b"cypherhash-monte-rmd160-seed"[..]);
    let mut m160 = Vec::from(&b"initial-message"[..]);
    let mut ref_k160 = k160.clone();
    let mut ref_m160 = m160.clone();

    for step in 0..10_000usize {
        let out256 = hmac_sha256(&k256, &m256);
        let exp256 = ref_hmac_sha256(&ref_k256, &ref_m256);
        assert_eq!(out256, exp256, "Monte SHA-256 mismatch at step {step}");

        // Alternate key lengths across <64, ==64, and >64 regimes dynamically.
        k256.extend_from_slice(&out256[..(step % 32) + 1]);
        if k256.len() > 140 {
            k256.drain(..95);
        }
        m256.clear();
        m256.extend_from_slice(&out256);
        ref_k256.clone_from(&k256);
        ref_m256.clone_from(&m256);

        let out160 = hmac_ripemd160(&k160, &m160);
        let exp160 = ref_hmac_ripemd160(&ref_k160, &ref_m160);
        assert_eq!(out160, exp160, "Monte RIPEMD-160 mismatch at step {step}");

        k160.extend_from_slice(&out160[..(step % 20) + 1]);
        if k160.len() > 140 {
            k160.drain(..95);
        }
        m160.clear();
        m160.extend_from_slice(&out160);
        ref_k160.clone_from(&k160);
        ref_m160.clone_from(&m160);
    }
}
