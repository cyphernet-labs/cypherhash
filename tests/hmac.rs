//! First-principles RFC 2104 / FIPS PUB 198-1 audit, `const fn` evaluation, key-schedule
//! algebraic identities, and constant-time tag verification tests for `cypherhash::hmac`.

use core::mem::size_of;
use cypherhash::hmac::{
    BLOCK_SIZE, Hmac, HmacRipemd160, HmacSha256, IPAD, OPAD, RIPEMD160_DIGEST_SIZE,
    RIPEMD160_MAX_INPUT_LEN, SHA256_DIGEST_SIZE, SHA256_MAX_INPUT_LEN, ct_eq, hmac,
    hmac_ripemd160, hmac_sha256, verify_hmac_ripemd160, verify_hmac_ripemd160_truncated,
    verify_hmac_sha256, verify_hmac_sha256_truncated,
};
use cypherhash::{Ripemd160, Sha256, ripemd160, sha256};

/// Literal textbook RFC 2104 oracle: `H((K_0 ^ 0x5c) || H((K_0 ^ 0x36) || m))` over SHA-256.
fn textbook_hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k0 = [0u8; 64];
    if key.len() <= 64 {
        k0[..key.len()].copy_from_slice(key);
    } else {
        k0[..32].copy_from_slice(&sha256(key));
    }

    let mut inner_input = Vec::with_capacity(64 + msg.len());
    for &b in &k0 {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(msg);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = [0u8; 64 + 32];
    for (i, &b) in k0.iter().enumerate() {
        outer_input[i] = b ^ 0x5c;
    }
    outer_input[64..].copy_from_slice(&inner_hash);
    sha256(&outer_input)
}

/// Literal textbook RFC 2104 oracle: `H((K_0 ^ 0x5c) || H((K_0 ^ 0x36) || m))` over RIPEMD-160.
fn textbook_hmac_ripemd160(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k0 = [0u8; 64];
    if key.len() <= 64 {
        k0[..key.len()].copy_from_slice(key);
    } else {
        k0[..20].copy_from_slice(&ripemd160(key));
    }

    let mut inner_input = Vec::with_capacity(64 + msg.len());
    for &b in &k0 {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(msg);
    let inner_hash = ripemd160(&inner_input);

    let mut outer_input = [0u8; 64 + 20];
    for (i, &b) in k0.iter().enumerate() {
        outer_input[i] = b ^ 0x5c;
    }
    outer_input[64..].copy_from_slice(&inner_hash);
    ripemd160(&outer_input)
}

#[test]
fn rfc2104_constants_and_in_place_pad_flip_exhaustive() {
    assert_eq!(BLOCK_SIZE, 64);
    assert_eq!(IPAD, 0x36);
    assert_eq!(OPAD, 0x5c);
    assert_eq!(SHA256_DIGEST_SIZE, 32);
    assert_eq!(RIPEMD160_DIGEST_SIZE, 20);
    assert_eq!(SHA256_MAX_INPUT_LEN, ((1u64 << 61) - 1) - 64);
    assert_eq!(RIPEMD160_MAX_INPUT_LEN, ((1u64 << 61) - 1) - 64);

    // IPAD and OPAD differ in exactly 4 of 8 bits (RFC 2104 Section 2 design criterion).
    assert_eq!((IPAD ^ OPAD).count_ones(), 4);

    // Exhaustive proof that flipping in place via `^= (IPAD ^ OPAD)` produces `k ^ OPAD` for every byte.
    for k in 0u8..=u8::MAX {
        let ipad_b = k ^ IPAD;
        let opad_b = ipad_b ^ (IPAD ^ OPAD);
        assert_eq!(opad_b, k ^ OPAD);
    }
}

#[test]
fn const_fn_compile_time_evaluation() {
    const EMPTY_SHA256: [u8; 32] = hmac_sha256(b"", b"");
    const EMPTY_RMD160: [u8; 20] = hmac_ripemd160(b"", b"");
    const FOX_SHA256: [u8; 32] = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
    const FOX_RMD160: [u8; 20] =
        hmac_ripemd160(b"key", b"The quick brown fox jumps over the lazy dog");
    const LONG_KEY: [u8; 80] = [0xaa; 80];
    const LONG_MSG: [u8; 73] =
        *b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data";
    const LONG_SHA256: [u8; 32] = hmac_sha256(&LONG_KEY, &LONG_MSG);
    const LONG_RMD160: [u8; 20] = hmac_ripemd160(&LONG_KEY, &LONG_MSG);

    const STREAMED_SHA256: [u8; 32] = {
        let mut mac = HmacSha256::new(&LONG_KEY);
        mac.update(b"Test Using Larger Than Block-Size Key ");
        mac.update(b"and Larger Than One Block-Size Data");
        let first = mac.finalize_reset();
        let (ipad, opad) = mac.key_states();
        let resumed = HmacSha256::from_key_states(ipad, opad).chain_update(&LONG_MSG);
        assert!(resumed.verify(&first));
        first
    };

    const STREAMED_RMD160: [u8; 20] = {
        let mut mac = HmacRipemd160::new(&LONG_KEY);
        mac.update(b"Test Using Larger Than Block-Size Key ");
        mac.update(b"and Larger Than One Block-Size Data");
        let first = mac.finalize_reset();
        let (ipad, opad) = mac.key_states();
        let resumed = HmacRipemd160::from_key_states(ipad, opad).chain_update(&LONG_MSG);
        assert!(resumed.verify(&first));
        first
    };

    const VERIFIED_256: bool = verify_hmac_sha256(&LONG_KEY, &LONG_MSG, &LONG_SHA256)
        && verify_hmac_sha256_truncated(&LONG_KEY, &LONG_MSG, &[LONG_SHA256[0], LONG_SHA256[1]])
        && ct_eq(&LONG_SHA256, &STREAMED_SHA256);
    const VERIFIED_160: bool = verify_hmac_ripemd160(&LONG_KEY, &LONG_MSG, &LONG_RMD160)
        && verify_hmac_ripemd160_truncated(&LONG_KEY, &LONG_MSG, &[LONG_RMD160[0], LONG_RMD160[1]])
        && ct_eq(&LONG_RMD160, &STREAMED_RMD160);

    const { assert!(VERIFIED_256) };
    const { assert!(VERIFIED_160) };
    assert_eq!(EMPTY_SHA256, textbook_hmac_sha256(b"", b""));
    assert_eq!(EMPTY_RMD160, textbook_hmac_ripemd160(b"", b""));
    assert_eq!(
        FOX_SHA256,
        textbook_hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")
    );
    assert_eq!(
        FOX_RMD160,
        textbook_hmac_ripemd160(b"key", b"The quick brown fox jumps over the lazy dog")
    );
    assert_eq!(LONG_SHA256, STREAMED_SHA256);
    assert_eq!(LONG_RMD160, STREAMED_RMD160);
}

#[test]
fn textbook_oracle_sweep_0_to_512_bytes() {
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
    let msg_buf: Vec<u8> = (0..512).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();

    for &key in keys {
        let mut s256 = HmacSha256::new(key);
        let mut r160 = HmacRipemd160::new(key);
        for len in 0..=512 {
            let msg = &msg_buf[..len];
            let exp256 = textbook_hmac_sha256(key, msg);
            let exp160 = textbook_hmac_ripemd160(key, msg);

            assert_eq!(hmac_sha256(key, msg), exp256, "sha256 one-shot k={} m={len}", key.len());
            assert_eq!(
                hmac_ripemd160(key, msg),
                exp160,
                "ripemd160 one-shot k={} m={len}",
                key.len()
            );

            s256.update(msg);
            assert_eq!(s256.bytes_hashed(), len as u64);
            assert_eq!(s256.finalize_reset(), exp256);
            assert_eq!(s256.bytes_hashed(), 0);

            r160.update(msg);
            assert_eq!(r160.bytes_hashed(), len as u64);
            assert_eq!(r160.finalize_reset(), exp160);
            assert_eq!(r160.bytes_hashed(), 0);
        }
    }
}

#[test]
fn rfc2104_key_normalization_identities() {
    let msg = b"Algebraic key normalization test across 64-byte block boundary!";

    // 1. Right-padding any key of length 0..64 with 0x00 bytes up to 64 bytes yields the exact same K_0.
    for klen in 0..64 {
        let raw_key: Vec<u8> = (0..klen).map(|i| (i as u8).wrapping_mul(19).wrapping_add(1)).collect();
        let mut padded_64 = [0u8; 64];
        padded_64[..klen].copy_from_slice(&raw_key);

        assert_eq!(hmac_sha256(&raw_key, msg), hmac_sha256(&padded_64, msg));
        assert_eq!(hmac_ripemd160(&raw_key, msg), hmac_ripemd160(&padded_64, msg));
        assert_eq!(
            HmacSha256::new(&raw_key).key_states(),
            HmacSha256::new(&padded_64).key_states()
        );
        assert_eq!(
            HmacRipemd160::new(&raw_key).key_states(),
            HmacRipemd160::new(&padded_64).key_states()
        );

        // Appending a non-zero byte (0x01) MUST produce a distinct key schedule and MAC.
        let mut non_zero_ext = raw_key.clone();
        non_zero_ext.push(0x01);
        assert_ne!(hmac_sha256(&raw_key, msg), hmac_sha256(&non_zero_ext, msg));
        assert_ne!(hmac_ripemd160(&raw_key, msg), hmac_ripemd160(&non_zero_ext, msg));
    }

    // 2. Keys strictly longer than 64 bytes (`65..=200`) are equivalent to `H(key)`,
    //    whereas a 64-byte key is used verbatim and MUST NOT be hashed!
    let exact_64 = [0x7bu8; 64];
    assert_ne!(hmac_sha256(&exact_64, msg), hmac_sha256(&sha256(&exact_64), msg));
    assert_ne!(
        hmac_ripemd160(&exact_64, msg),
        hmac_ripemd160(&ripemd160(&exact_64), msg)
    );

    for klen in 65..=200 {
        let long_key: Vec<u8> = (0..klen).map(|i| (i as u8).wrapping_mul(53).wrapping_add(7)).collect();
        let hashed_256 = sha256(&long_key);
        let hashed_160 = ripemd160(&long_key);

        assert_eq!(hmac_sha256(&long_key, msg), hmac_sha256(&hashed_256, msg));
        assert_eq!(hmac_ripemd160(&long_key, msg), hmac_ripemd160(&hashed_160, msg));
        assert_eq!(
            HmacSha256::new(&long_key).key_states(),
            HmacSha256::new(&hashed_256).key_states()
        );
        assert_eq!(
            HmacRipemd160::new(&long_key).key_states(),
            HmacRipemd160::new(&hashed_160).key_states()
        );
    }
}

#[test]
fn footprint_and_debug_secret_redaction() {
    assert_eq!(size_of::<HmacSha256>(), size_of::<Sha256>() + 64);
    assert_eq!(size_of::<HmacSha256>(), 168);
    assert_eq!(size_of::<HmacRipemd160>(), size_of::<Ripemd160>() + 40);
    assert!(size_of::<HmacRipemd160>() <= 136);
    assert_eq!(size_of::<Hmac<Sha256>>(), size_of::<HmacSha256>());
    assert_eq!(size_of::<Hmac<Ripemd160>>(), size_of::<HmacRipemd160>());

    let secret_key = b"TOP_SECRET_MASTER_HMAC_KEY_DO_NOT_LOG_1234567890";
    let mut mac256 = HmacSha256::new(secret_key);
    mac256.update(b"payload");
    let dbg256 = format!("{mac256:?}");
    assert!(dbg256.contains("HmacSha256"));
    assert!(dbg256.contains("bytes_hashed: 7"));
    assert!(!dbg256.contains("ipad_state"));
    assert!(!dbg256.contains("opad_state"));
    let (ipad256, opad256) = mac256.key_states();
    assert!(!dbg256.contains(&ipad256[0].to_string()));
    assert!(!dbg256.contains(&opad256[0].to_string()));

    let mut mac160 = HmacRipemd160::new(secret_key);
    mac160.update(b"payload12");
    let dbg160 = format!("{mac160:?}");
    assert!(dbg160.contains("HmacRipemd160"));
    assert!(dbg160.contains("bytes_hashed: 9"));
    assert!(!dbg160.contains("ipad_state"));
    assert!(!dbg160.contains("opad_state"));
    let (ipad160, opad160) = mac160.key_states();
    assert!(!dbg160.contains(&ipad160[0].to_string()));
    assert!(!dbg160.contains(&opad160[0].to_string()));

    let g256 = Hmac::<Sha256>::new(secret_key).chain_update(b"payload");
    assert_eq!(format!("{g256:?}"), dbg256);
}

#[test]
fn constant_time_verification_exhaustive_bit_flips_and_truncation() {
    let key = b"constant-time-verification-key";
    let msg = b"authenticated message body spanning more than one 64-byte block of input data!";

    let tag256 = hmac_sha256(key, msg);
    let tag160 = hmac_ripemd160(key, msg);

    assert!(HmacSha256::new(key).chain_update(msg).verify(&tag256));
    assert!(HmacSha256::new(key).chain_update(msg).verify_slice(&tag256));
    assert!(verify_hmac_sha256(key, msg, &tag256));

    assert!(HmacRipemd160::new(key).chain_update(msg).verify(&tag160));
    assert!(HmacRipemd160::new(key).chain_update(msg).verify_slice(&tag160));
    assert!(verify_hmac_ripemd160(key, msg, &tag160));

    // Flipping any single bit among all 256 bits of HMAC-SHA-256 MUST fail verification.
    for bit in 0..256 {
        let mut forged = tag256;
        forged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!ct_eq(&tag256, &forged), "ct_eq accepted bit flip {bit}");
        assert!(!verify_hmac_sha256(key, msg, &forged));
        assert!(!HmacSha256::new(key).chain_update(msg).verify(&forged));
        assert!(!HmacSha256::new(key).chain_update(msg).verify_slice(&forged));
        assert!(!Hmac::<Sha256>::new(key).chain_update(msg).verify(&forged));
    }

    // Flipping any single bit among all 160 bits of HMAC-RIPEMD-160 MUST fail verification.
    for bit in 0..160 {
        let mut forged = tag160;
        forged[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!ct_eq(&tag160, &forged), "ct_eq accepted bit flip {bit}");
        assert!(!verify_hmac_ripemd160(key, msg, &forged));
        assert!(!HmacRipemd160::new(key).chain_update(msg).verify(&forged));
        assert!(!HmacRipemd160::new(key).chain_update(msg).verify_slice(&forged));
        assert!(!Hmac::<Ripemd160>::new(key).chain_update(msg).verify(&forged));
    }

    // Truncated verification: 0-byte empty prefix MUST be rejected (prevents vacuous forgery).
    assert!(!verify_hmac_sha256_truncated(key, msg, b""));
    assert!(!HmacSha256::new(key).chain_update(msg).verify_truncated(b""));
    assert!(!Hmac::<Sha256>::new(key).chain_update(msg).verify_truncated(b""));
    assert!(!verify_hmac_ripemd160_truncated(key, msg, b""));
    assert!(!HmacRipemd160::new(key).chain_update(msg).verify_truncated(b""));
    assert!(!Hmac::<Ripemd160>::new(key).chain_update(msg).verify_truncated(b""));

    // Valid prefixes 1..=DIGEST_SIZE succeed; flipping the last byte of any prefix fails;
    // verify_slice ONLY accepts exact full length.
    for tlen in 1..=32 {
        let prefix = &tag256[..tlen];
        assert!(verify_hmac_sha256_truncated(key, msg, prefix));
        assert!(HmacSha256::new(key).chain_update(msg).verify_truncated(prefix));
        assert!(Hmac::<Sha256>::new(key).chain_update(msg).verify_truncated(prefix));
        assert_eq!(
            HmacSha256::new(key).chain_update(msg).verify_slice(prefix),
            tlen == 32
        );

        let mut bad_prefix = prefix.to_vec();
        *bad_prefix.last_mut().unwrap() ^= 0x01;
        assert!(!verify_hmac_sha256_truncated(key, msg, &bad_prefix));
    }

    for tlen in 1..=20 {
        let prefix = &tag160[..tlen];
        assert!(verify_hmac_ripemd160_truncated(key, msg, prefix));
        assert!(HmacRipemd160::new(key).chain_update(msg).verify_truncated(prefix));
        assert!(Hmac::<Ripemd160>::new(key).chain_update(msg).verify_truncated(prefix));
        assert_eq!(
            HmacRipemd160::new(key).chain_update(msg).verify_slice(prefix),
            tlen == 20
        );

        let mut bad_prefix = prefix.to_vec();
        *bad_prefix.last_mut().unwrap() ^= 0x80;
        assert!(!verify_hmac_ripemd160_truncated(key, msg, &bad_prefix));
    }

    // Overlong tags (> DIGEST_SIZE) MUST be rejected by both verify_slice and verify_truncated.
    let mut overlong256 = tag256.to_vec();
    overlong256.push(0x00);
    assert!(!verify_hmac_sha256_truncated(key, msg, &overlong256));
    assert!(!HmacSha256::new(key).chain_update(msg).verify_slice(&overlong256));

    let mut overlong160 = tag160.to_vec();
    overlong160.push(0x00);
    assert!(!verify_hmac_ripemd160_truncated(key, msg, &overlong160));
    assert!(!HmacRipemd160::new(key).chain_update(msg).verify_slice(&overlong160));
}

#[test]
fn generic_hmac_wrapper_and_state_lifecycle() {
    let key = b"generic-wrapper-test-key-0123456789";
    let part1 = b"first message segment across ";
    let part2 = b"a 64-byte compression block boundary with trailing remainder bytes!";
    let mut full = Vec::new();
    full.extend_from_slice(part1);
    full.extend_from_slice(part2);

    let expected256 = hmac::<Sha256>(key, &full);
    let expected160 = hmac::<Ripemd160>(key, &full);
    assert_eq!(expected256, hmac_sha256(key, &full));
    assert_eq!(expected160, hmac_ripemd160(key, &full));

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
    assert_eq!(g256.finalize(), hmac_sha256(key, b"second message"));

    // Cloned fork remained independent at `part1`.
    fork256.update(b"different suffix");
    let mut alt = part1.to_vec();
    alt.extend_from_slice(b"different suffix");
    let (ipad, opad) = fork256.key_states();
    assert_eq!(fork256.into_inner().finalize(), hmac_sha256(key, &alt));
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
            .into_inner()
            .finalize(),
        expected160
    );
}

#[cfg(feature = "std")]
#[test]
fn std_io_write_support() {
    use std::io::Write;

    let key = b"std-io-write-hmac-key";
    let payload: Vec<u8> = (0..1000).map(|i| (i & 0xff) as u8).collect();

    let mut w256 = HmacSha256::new(key);
    let mut wg256 = Hmac::<Sha256>::new(key);
    let mut w160 = HmacRipemd160::new(key);
    let mut wg160 = Hmac::<Ripemd160>::new(key);

    for chunk in payload.chunks(73) {
        w256.write_all(chunk).unwrap();
        wg256.write_all(chunk).unwrap();
        w160.write_all(chunk).unwrap();
        wg160.write_all(chunk).unwrap();
    }
    w256.flush().unwrap();
    wg256.flush().unwrap();
    w160.flush().unwrap();
    wg160.flush().unwrap();

    assert_eq!(w256.finalize(), hmac_sha256(key, &payload));
    assert_eq!(wg256.finalize(), hmac_sha256(key, &payload));
    assert_eq!(w160.finalize(), hmac_ripemd160(key, &payload));
    assert_eq!(wg160.finalize(), hmac_ripemd160(key, &payload));
}
