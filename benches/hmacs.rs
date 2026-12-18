mod common;

use common::{Runner, SplitMix64, format_size};
use cypherhash::hmac::{
    HmacRipemd160, HmacSha256, hmac_ripemd160, hmac_sha256, verify_hmac_ripemd160,
    verify_hmac_sha256,
};
use hmac::{Hmac, HmacReset, KeyInit, Mac, SimpleHmac, SimpleHmacReset};
use std::hint::black_box;

type RefHmacSha256 = Hmac<sha2::Sha256>;
type RefResetSha256 = HmacReset<sha2::Sha256>;
type RefSimpleSha256 = SimpleHmac<sha2::Sha256>;
type RefSimpleResetSha256 = SimpleHmacReset<sha2::Sha256>;

type RefHmacRipemd160 = Hmac<ripemd::Ripemd160>;
type RefResetRipemd160 = HmacReset<ripemd::Ripemd160>;
type RefSimpleRipemd160 = SimpleHmac<ripemd::Ripemd160>;
type RefSimpleResetRipemd160 = SimpleHmacReset<ripemd::Ripemd160>;

const ONESHOT_SIZES: &[usize] = &[0, 32, 64, 256, 1024, 16 * 1024, 64 * 1024, 1024 * 1024];
const REUSE_SIZES: &[usize] = &[0, 32, 64, 256, 1024, 16 * 1024, 64 * 1024];

fn ref_sha256_oneshot(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <RefHmacSha256 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn ref_ripemd160_oneshot(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut mac = <RefHmacRipemd160 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn main() {
    let mut runner = Runner::new(
        "hmacs",
        "Algorithms: HMAC-SHA-256 & HMAC-RIPEMD-160 | Dev crate: `hmac` (0.13) with `sha2` (0.11) & `ripemd` (0.2)\n\
         Note: `sha2` uses runtime CPU SHA intrinsics when available unless built with `RUSTFLAGS='--cfg sha2_backend=\"soft\"'`.",
    );

    let mut rng = SplitMix64::new(0x2104_0198_2026_bebe);
    let key_pool = rng.bytes(256);
    let master = rng.bytes(1024 * 1024);

    let key20 = &key_pool[..20];
    let key32 = &key_pool[..32];
    let key64 = &key_pool[..64];
    let key131 = &key_pool[..131];

    // ========================================================================
    // PART A: HMAC-SHA-256
    // ========================================================================

    // 1. Key Initialization (`new`)
    for &(kname, key) in &[
        ("32 B (<= block)", key32),
        ("64 B (== block)", key64),
        ("131 B (> block, hashes key)", key131),
    ] {
        let title = format!("HMAC-SHA-256 Key Init | key = {kname}");
        runner.group(&title, 0, |g| {
            g.bench("cypherhash", "cypherhash::HmacSha256::new", || {
                HmacSha256::new(black_box(key))
            });

            g.bench("HMAC-SHA-256 | hmac::Hmac", "hmac::Hmac::<Sha256>::new_from_slice", || {
                <RefHmacSha256 as KeyInit>::new_from_slice(black_box(key)).unwrap()
            });

            g.bench(
                "HMAC-SHA-256 | hmac::HmacReset",
                "hmac::HmacReset::<Sha256>::new_from_slice",
                || <RefResetSha256 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );

            g.bench(
                "HMAC-SHA-256 | hmac::SimpleHmac",
                "hmac::SimpleHmac::<Sha256>::new_from_slice",
                || <RefSimpleSha256 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );

            g.bench(
                "HMAC-SHA-256 | hmac::SimpleHmacReset",
                "hmac::SimpleHmacReset::<Sha256>::new_from_slice",
                || <RefSimpleResetSha256 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );
        });
    }

    // 2. One-Shot HMAC-SHA-256 (32 B key)
    for &size in ONESHOT_SIZES {
        let payload = &master[..size];
        let expected = hmac_sha256(key32, payload);
        assert_eq!(ref_sha256_oneshot(key32, payload), expected);

        let title = format!("HMAC-SHA-256 One-Shot (32 B key) | {}", format_size(size));
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::hmac_sha256", || {
                hmac_sha256(black_box(key32), black_box(payload))
            });

            g.bench("HMAC-SHA-256 | hmac::Hmac", "hmac::Hmac<Sha256> (one-shot)", || {
                let mut mac =
                    <RefHmacSha256 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });

            g.bench("HMAC-SHA-256 | hmac::SimpleHmac", "hmac::SimpleHmac<Sha256> (one-shot)", || {
                let mut mac =
                    <RefSimpleSha256 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });
        });
    }

    // 3. One-Shot HMAC-SHA-256 with Long Key (131 B > 64 B block)
    for &size in &[32usize, 1024] {
        let payload = &master[..size];
        assert_eq!(hmac_sha256(key131, payload), ref_sha256_oneshot(key131, payload));

        let title = format!(
            "HMAC-SHA-256 One-Shot (131 B long key) | {}",
            format_size(size)
        );
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::hmac_sha256", || {
                hmac_sha256(black_box(key131), black_box(payload))
            });

            g.bench("HMAC-SHA-256 | hmac::Hmac", "hmac::Hmac<Sha256> (one-shot)", || {
                let mut mac =
                    <RefHmacSha256 as KeyInit>::new_from_slice(black_box(key131)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });

            g.bench("HMAC-SHA-256 | hmac::SimpleHmac", "hmac::SimpleHmac<Sha256> (one-shot)", || {
                let mut mac =
                    <RefSimpleSha256 as KeyInit>::new_from_slice(black_box(key131)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });
        });
    }

    // 4. Keyed Reuse (`finalize_reset`) for HMAC-SHA-256 (32 B key)
    for &size in REUSE_SIZES {
        let payload = &master[..size];
        let expected = hmac_sha256(key32, payload);

        let title = format!(
            "HMAC-SHA-256 Keyed Reuse (finalize_reset) | {}",
            format_size(size)
        );
        runner.group(&title, size, |g| {
            let mut cy = HmacSha256::new(key32);
            cy.update(payload);
            assert_eq!(cy.finalize_reset(), expected);

            g.bench("cypherhash", "cypherhash::HmacSha256::finalize_reset", || {
                cy.update(black_box(payload));
                cy.finalize_reset()
            });

            let mut ref_reset = <RefResetSha256 as KeyInit>::new_from_slice(key32).unwrap();
            ref_reset.update(payload);
            assert_eq!(
                <[u8; 32]>::from(ref_reset.finalize_reset().into_bytes()),
                expected
            );

            g.bench("HMAC-SHA-256 | hmac::HmacReset", "hmac::HmacReset<Sha256>::finalize_reset", || {
                ref_reset.update(black_box(payload));
                ref_reset.finalize_reset().into_bytes()
            });

            let mut ref_simple_reset =
                <RefSimpleResetSha256 as KeyInit>::new_from_slice(key32).unwrap();
            ref_simple_reset.update(payload);
            assert_eq!(
                <[u8; 32]>::from(ref_simple_reset.finalize_reset().into_bytes()),
                expected
            );

            g.bench(
                "HMAC-SHA-256 | hmac::SimpleHmacReset",
                "hmac::SimpleHmacReset<Sha256>::finalize_reset",
                || {
                    ref_simple_reset.update(black_box(payload));
                    ref_simple_reset.finalize_reset().into_bytes()
                },
            );
        });
    }

    // 5. HMAC-SHA-256 Chunked Streaming (64 KiB in 251 B chunks)
    let stream_64k = &master[..64 * 1024];
    runner.group(
        "HMAC-SHA-256 Chunked Streaming | 64 KiB in 251 B chunks",
        stream_64k.len(),
        |g| {
            g.bench("cypherhash", "cypherhash::HmacSha256 (chunked)", || {
                let mut mac = HmacSha256::new(black_box(key32));
                for chunk in black_box(stream_64k).chunks(black_box(251)) {
                    mac.update(black_box(chunk));
                }
                mac.finalize()
            });

            g.bench("HMAC-SHA-256 | hmac::Hmac", "hmac::Hmac<Sha256> (chunked)", || {
                let mut mac =
                    <RefHmacSha256 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                for chunk in black_box(stream_64k).chunks(black_box(251)) {
                    mac.update(black_box(chunk));
                }
                mac.finalize().into_bytes()
            });
        },
    );

    // 6. HMAC-SHA-256 Constant-Time Tag Verification (64 B payload)
    let msg64 = &master[..64];
    let valid_tag256 = hmac_sha256(key32, msg64);
    let mut bad_tag256 = valid_tag256;
    bad_tag256[31] ^= 0x01;

    for &(tag_kind, tag) in &[("valid tag", &valid_tag256), ("tampered tag", &bad_tag256)] {
        let should_pass = tag_kind == "valid tag";
        assert_eq!(verify_hmac_sha256(key32, msg64, tag), should_pass);

        let title = format!("HMAC-SHA-256 One-Shot Verify (64 B msg) | {tag_kind}");
        runner.group(&title, 0, |g| {
            g.bench("cypherhash", "cypherhash::verify_hmac_sha256", || {
                verify_hmac_sha256(black_box(key32), black_box(msg64), black_box(tag))
            });

            g.bench(
                "HMAC-SHA-256 | hmac::Hmac",
                "hmac::Hmac<Sha256>::verify_slice",
                || {
                    let mut mac =
                        <RefHmacSha256 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                    mac.update(black_box(msg64));
                    mac.verify_slice(black_box(tag.as_slice())).is_ok()
                },
            );
        });

        let title_reuse = format!("HMAC-SHA-256 Keyed Verify-Reset (64 B msg) | {tag_kind}");
        runner.group(&title_reuse, 0, |g| {
            let mut cy = HmacSha256::new(key32);
            g.bench("cypherhash", "cypherhash::HmacSha256::verify_reset", || {
                cy.update(black_box(msg64));
                cy.verify_reset(black_box(tag))
            });

            let mut ref_reset = <RefResetSha256 as KeyInit>::new_from_slice(key32).unwrap();
            g.bench(
                "HMAC-SHA-256 | hmac::HmacReset",
                "hmac::HmacReset<Sha256>::verify_slice_reset",
                || {
                    ref_reset.update(black_box(msg64));
                    ref_reset
                        .verify_slice_reset(black_box(tag.as_slice()))
                        .is_ok()
                },
            );
        });
    }

    // ========================================================================
    // PART B: HMAC-RIPEMD-160
    // ========================================================================

    // 7. Key Initialization (`new`)
    for &(kname, key) in &[
        ("20 B (digest len)", key20),
        ("32 B (<= block)", key32),
        ("64 B (== block)", key64),
        ("131 B (> block, hashes key)", key131),
    ] {
        let title = format!("HMAC-RIPEMD-160 Key Init | key = {kname}");
        runner.group(&title, 0, |g| {
            g.bench("cypherhash", "cypherhash::HmacRipemd160::new", || {
                HmacRipemd160::new(black_box(key))
            });

            g.bench(
                "HMAC-RIPEMD-160 | hmac::Hmac",
                "hmac::Hmac::<Ripemd160>::new_from_slice",
                || <RefHmacRipemd160 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );

            g.bench(
                "HMAC-RIPEMD-160 | hmac::HmacReset",
                "hmac::HmacReset::<Ripemd160>::new_from_slice",
                || <RefResetRipemd160 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );

            g.bench(
                "HMAC-RIPEMD-160 | hmac::SimpleHmac",
                "hmac::SimpleHmac::<Ripemd160>::new_from_slice",
                || <RefSimpleRipemd160 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );

            g.bench(
                "HMAC-RIPEMD-160 | hmac::SimpleHmacReset",
                "hmac::SimpleHmacReset::<Ripemd160>::new_from_slice",
                || <RefSimpleResetRipemd160 as KeyInit>::new_from_slice(black_box(key)).unwrap(),
            );
        });
    }

    // 8. One-Shot HMAC-RIPEMD-160 (32 B key)
    for &size in ONESHOT_SIZES {
        let payload = &master[..size];
        let expected = hmac_ripemd160(key32, payload);
        assert_eq!(ref_ripemd160_oneshot(key32, payload), expected);

        let title = format!("HMAC-RIPEMD-160 One-Shot (32 B key) | {}", format_size(size));
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::hmac_ripemd160", || {
                hmac_ripemd160(black_box(key32), black_box(payload))
            });

            g.bench("HMAC-RIPEMD-160 | hmac::Hmac", "hmac::Hmac<Ripemd160> (one-shot)", || {
                let mut mac =
                    <RefHmacRipemd160 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });

            g.bench(
                "HMAC-RIPEMD-160 | hmac::SimpleHmac",
                "hmac::SimpleHmac<Ripemd160> (one-shot)",
                || {
                    let mut mac =
                        <RefSimpleRipemd160 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                    mac.update(black_box(payload));
                    mac.finalize().into_bytes()
                },
            );
        });
    }

    // 9. One-Shot HMAC-RIPEMD-160 with Long Key (131 B > 64 B block)
    for &size in &[32usize, 1024] {
        let payload = &master[..size];
        assert_eq!(
            hmac_ripemd160(key131, payload),
            ref_ripemd160_oneshot(key131, payload)
        );

        let title = format!(
            "HMAC-RIPEMD-160 One-Shot (131 B long key) | {}",
            format_size(size)
        );
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::hmac_ripemd160", || {
                hmac_ripemd160(black_box(key131), black_box(payload))
            });

            g.bench("HMAC-RIPEMD-160 | hmac::Hmac", "hmac::Hmac<Ripemd160> (one-shot)", || {
                let mut mac =
                    <RefHmacRipemd160 as KeyInit>::new_from_slice(black_box(key131)).unwrap();
                mac.update(black_box(payload));
                mac.finalize().into_bytes()
            });

            g.bench(
                "HMAC-RIPEMD-160 | hmac::SimpleHmac",
                "hmac::SimpleHmac<Ripemd160> (one-shot)",
                || {
                    let mut mac =
                        <RefSimpleRipemd160 as KeyInit>::new_from_slice(black_box(key131)).unwrap();
                    mac.update(black_box(payload));
                    mac.finalize().into_bytes()
                },
            );
        });
    }

    // 10. Keyed Reuse (`finalize_reset`) for HMAC-RIPEMD-160 (32 B key)
    for &size in REUSE_SIZES {
        let payload = &master[..size];
        let expected = hmac_ripemd160(key32, payload);

        let title = format!(
            "HMAC-RIPEMD-160 Keyed Reuse (finalize_reset) | {}",
            format_size(size)
        );
        runner.group(&title, size, |g| {
            let mut cy = HmacRipemd160::new(key32);
            cy.update(payload);
            assert_eq!(cy.finalize_reset(), expected);

            g.bench(
                "cypherhash",
                "cypherhash::HmacRipemd160::finalize_reset",
                || {
                    cy.update(black_box(payload));
                    cy.finalize_reset()
                },
            );

            let mut ref_reset = <RefResetRipemd160 as KeyInit>::new_from_slice(key32).unwrap();
            ref_reset.update(payload);
            assert_eq!(
                <[u8; 20]>::from(ref_reset.finalize_reset().into_bytes()),
                expected
            );

            g.bench(
                "HMAC-RIPEMD-160 | hmac::HmacReset",
                "hmac::HmacReset<Ripemd160>::finalize_reset",
                || {
                    ref_reset.update(black_box(payload));
                    ref_reset.finalize_reset().into_bytes()
                },
            );

            let mut ref_simple_reset =
                <RefSimpleResetRipemd160 as KeyInit>::new_from_slice(key32).unwrap();
            ref_simple_reset.update(payload);
            assert_eq!(
                <[u8; 20]>::from(ref_simple_reset.finalize_reset().into_bytes()),
                expected
            );

            g.bench(
                "HMAC-RIPEMD-160 | hmac::SimpleHmacReset",
                "hmac::SimpleHmacReset<Ripemd160>::finalize_reset",
                || {
                    ref_simple_reset.update(black_box(payload));
                    ref_simple_reset.finalize_reset().into_bytes()
                },
            );
        });
    }

    // 11. HMAC-RIPEMD-160 Chunked Streaming (64 KiB in 251 B chunks)
    runner.group(
        "HMAC-RIPEMD-160 Chunked Streaming | 64 KiB in 251 B chunks",
        stream_64k.len(),
        |g| {
            g.bench("cypherhash", "cypherhash::HmacRipemd160 (chunked)", || {
                let mut mac = HmacRipemd160::new(black_box(key32));
                for chunk in black_box(stream_64k).chunks(black_box(251)) {
                    mac.update(black_box(chunk));
                }
                mac.finalize()
            });

            g.bench("HMAC-RIPEMD-160 | hmac::Hmac", "hmac::Hmac<Ripemd160> (chunked)", || {
                let mut mac =
                    <RefHmacRipemd160 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                for chunk in black_box(stream_64k).chunks(black_box(251)) {
                    mac.update(black_box(chunk));
                }
                mac.finalize().into_bytes()
            });
        },
    );

    // 12. HMAC-RIPEMD-160 Constant-Time Tag Verification (64 B payload)
    let valid_tag160 = hmac_ripemd160(key32, msg64);
    let mut bad_tag160 = valid_tag160;
    bad_tag160[19] ^= 0x01;

    for &(tag_kind, tag) in &[("valid tag", &valid_tag160), ("tampered tag", &bad_tag160)] {
        let should_pass = tag_kind == "valid tag";
        assert_eq!(verify_hmac_ripemd160(key32, msg64, tag), should_pass);

        let title = format!("HMAC-RIPEMD-160 One-Shot Verify (64 B msg) | {tag_kind}");
        runner.group(&title, 0, |g| {
            g.bench("cypherhash", "cypherhash::verify_hmac_ripemd160", || {
                verify_hmac_ripemd160(black_box(key32), black_box(msg64), black_box(tag))
            });

            g.bench(
                "HMAC-RIPEMD-160 | hmac::Hmac",
                "hmac::Hmac<Ripemd160>::verify_slice",
                || {
                    let mut mac =
                        <RefHmacRipemd160 as KeyInit>::new_from_slice(black_box(key32)).unwrap();
                    mac.update(black_box(msg64));
                    mac.verify_slice(black_box(tag.as_slice())).is_ok()
                },
            );
        });

        let title_reuse = format!("HMAC-RIPEMD-160 Keyed Verify-Reset (64 B msg) | {tag_kind}");
        runner.group(&title_reuse, 0, |g| {
            let mut cy = HmacRipemd160::new(key32);
            g.bench(
                "cypherhash",
                "cypherhash::HmacRipemd160::verify_reset",
                || {
                    cy.update(black_box(msg64));
                    cy.verify_reset(black_box(tag))
                },
            );

            let mut ref_reset = <RefResetRipemd160 as KeyInit>::new_from_slice(key32).unwrap();
            g.bench(
                "HMAC-RIPEMD-160 | hmac::HmacReset",
                "hmac::HmacReset<Ripemd160>::verify_slice_reset",
                || {
                    ref_reset.update(black_box(msg64));
                    ref_reset
                        .verify_slice_reset(black_box(tag.as_slice()))
                        .is_ok()
                },
            );
        });
    }

    // ========================================================================
    // PART C: Composite HMAC Protocols (HKDF & PBKDF2)
    // ========================================================================
    let salt = &key_pool[..16];
    let ikm = &key_pool[16..48];
    let info = b"cypherhash-hkdf-benchmark-context";

    let cy_hkdf = || -> [u8; 64] {
        let prk = hmac_sha256(black_box(salt), black_box(ikm));
        let mut mac = HmacSha256::new(&prk);
        mac.update(black_box(info));
        mac.update(&[1u8]);
        let t1 = mac.finalize_reset();
        mac.update(&t1);
        mac.update(black_box(info));
        mac.update(&[2u8]);
        let t2 = mac.finalize();
        let mut okm = [0u8; 64];
        okm[..32].copy_from_slice(&t1);
        okm[32..].copy_from_slice(&t2);
        okm
    };
    let ref_hkdf = || -> [u8; 64] {
        let prk = ref_sha256_oneshot(black_box(salt), black_box(ikm));
        let mut mac = <RefResetSha256 as KeyInit>::new_from_slice(&prk).unwrap();
        mac.update(black_box(info));
        mac.update(&[1u8]);
        let t1 = mac.finalize_reset().into_bytes();
        mac.update(&t1);
        mac.update(black_box(info));
        mac.update(&[2u8]);
        let t2 = mac.finalize().into_bytes();
        let mut okm = [0u8; 64];
        okm[..32].copy_from_slice(&t1);
        okm[32..].copy_from_slice(&t2);
        okm
    };
    assert_eq!(cy_hkdf(), ref_hkdf());

    runner.group("Composite | HKDF-SHA-256 (Extract + 64 B Expand)", 0, |g| {
        g.bench("cypherhash", "cypherhash HKDF-SHA-256", cy_hkdf);
        g.bench("HMAC-SHA-256 | hmac::HmacReset", "hmac::HmacReset HKDF-SHA-256", ref_hkdf);
    });

    let pbkdf_pass = b"correct-horse-battery-staple";
    let pbkdf_salt = b"cypherhash-salt-01";
    let pbkdf_iters = 1000u32;

    let cy_pbkdf2_256 = || -> [u8; 32] {
        let mut prf = HmacSha256::new(black_box(pbkdf_pass));
        prf.update(black_box(pbkdf_salt));
        prf.update(&1u32.to_be_bytes());
        let mut u = prf.finalize_reset();
        let mut acc = u;
        for _ in 1..pbkdf_iters {
            prf.update(&u);
            u = prf.finalize_reset();
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        acc
    };
    let ref_pbkdf2_256 = || -> [u8; 32] {
        let mut prf = <RefResetSha256 as KeyInit>::new_from_slice(black_box(pbkdf_pass)).unwrap();
        prf.update(black_box(pbkdf_salt));
        prf.update(&1u32.to_be_bytes());
        let mut u: [u8; 32] = prf.finalize_reset().into_bytes().into();
        let mut acc = u;
        for _ in 1..pbkdf_iters {
            prf.update(&u);
            u = prf.finalize_reset().into_bytes().into();
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        acc
    };
    assert_eq!(cy_pbkdf2_256(), ref_pbkdf2_256());

    runner.group("Composite | PBKDF2-HMAC-SHA-256 (1000 iterations)", 0, |g| {
        g.bench("cypherhash", "cypherhash PBKDF2-HMAC-SHA-256", cy_pbkdf2_256);
        g.bench(
            "HMAC-SHA-256 | hmac::HmacReset",
            "hmac::HmacReset PBKDF2-HMAC-SHA-256",
            ref_pbkdf2_256,
        );
    });

    let cy_pbkdf2_160 = || -> [u8; 20] {
        let mut prf = HmacRipemd160::new(black_box(pbkdf_pass));
        prf.update(black_box(pbkdf_salt));
        prf.update(&1u32.to_be_bytes());
        let mut u = prf.finalize_reset();
        let mut acc = u;
        for _ in 1..pbkdf_iters {
            prf.update(&u);
            u = prf.finalize_reset();
            for i in 0..20 {
                acc[i] ^= u[i];
            }
        }
        acc
    };
    let ref_pbkdf2_160 = || -> [u8; 20] {
        let mut prf = <RefResetRipemd160 as KeyInit>::new_from_slice(black_box(pbkdf_pass)).unwrap();
        prf.update(black_box(pbkdf_salt));
        prf.update(&1u32.to_be_bytes());
        let mut u: [u8; 20] = prf.finalize_reset().into_bytes().into();
        let mut acc = u;
        for _ in 1..pbkdf_iters {
            prf.update(&u);
            u = prf.finalize_reset().into_bytes().into();
            for i in 0..20 {
                acc[i] ^= u[i];
            }
        }
        acc
    };
    assert_eq!(cy_pbkdf2_160(), ref_pbkdf2_160());

    runner.group("Composite | PBKDF2-HMAC-RIPEMD-160 (1000 iterations)", 0, |g| {
        g.bench(
            "cypherhash",
            "cypherhash PBKDF2-HMAC-RIPEMD-160",
            cy_pbkdf2_160,
        );
        g.bench(
            "HMAC-RIPEMD-160 | hmac::HmacReset",
            "hmac::HmacReset PBKDF2-HMAC-RIPEMD-160",
            ref_pbkdf2_160,
        );
    });

    runner.finish();
}
