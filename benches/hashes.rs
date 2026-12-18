mod common;

use common::{Runner, SplitMix64, format_size};
use cypherhash::{Ripemd160, Sha256, ripemd160, sha256};
use ripemd::Digest as _;
use ripemd::digest::array::Array;
use ripemd::digest::block_api::{Block, UpdateCore};
use std::hint::black_box;

const PAYLOAD_SIZES: &[usize] = &[0, 32, 64, 256, 1024, 16 * 1024, 64 * 1024, 1024 * 1024];
const BLOCK_COUNTS: &[usize] = &[1, 16, 1024];

fn digest_to_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn main() {
    let mut runner = Runner::new(
        "hashes",
        "Algorithms: SHA-256 & RIPEMD-160 | Dev crates: `sha2` (0.11), `sha256` (1.6), `ripemd` (0.2)\n\
         Note: `sha2` uses runtime CPU SHA intrinsics when available unless built with `RUSTFLAGS='--cfg sha2_backend=\"soft\"'`.\n\
         Note: `::sha256::digest` returns a heap-allocated lowercase hex `String` (includes hex encoding).",
    );

    let mut rng = SplitMix64::new(0x243f_6a88_85a3_08d3);
    let master = rng.bytes(1024 * 1024);

    // ------------------------------------------------------------------------
    // 1. SHA-256: One-Shot, Streaming & Finalize-Reset across Payload Sizes
    // ------------------------------------------------------------------------
    for &size in PAYLOAD_SIZES {
        let payload = &master[..size];
        let expected = sha256(payload);
        let expected_hex = digest_to_hex(&expected);
        assert_eq!(<[u8; 32]>::from(sha2::Sha256::digest(payload)), expected);
        assert_eq!(::sha256::digest(payload), expected_hex);

        let title = format!("SHA-256 | {}", format_size(size));
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::sha256 (one-shot)", || {
                sha256(black_box(payload))
            });

            g.bench("cypherhash", "cypherhash::Sha256 (stream)", || {
                let mut h = Sha256::new();
                h.update(black_box(payload));
                h.finalize()
            });

            let mut cy_reuse = Sha256::new();
            g.bench("cypherhash", "cypherhash::Sha256 (finalize_reset)", || {
                cy_reuse.update(black_box(payload));
                cy_reuse.finalize_reset()
            });

            g.bench("SHA-256 | sha2", "sha2::Sha256::digest (one-shot)", || {
                sha2::Sha256::digest(black_box(payload))
            });

            g.bench("SHA-256 | sha2", "sha2::Sha256 (stream)", || {
                let mut h = sha2::Sha256::new();
                sha2::Digest::update(&mut h, black_box(payload));
                h.finalize()
            });

            let mut sha2_reuse = sha2::Sha256::new();
            g.bench("SHA-256 | sha2", "sha2::Sha256 (finalize_reset)", || {
                sha2::Digest::update(&mut sha2_reuse, black_box(payload));
                sha2_reuse.finalize_reset()
            });

            g.bench("SHA-256 | sha256", "sha256::digest (one-shot hex String)", || {
                ::sha256::digest(black_box(payload))
            });
        });
    }

    // ------------------------------------------------------------------------
    // 2. SHA-256: Chunked Streaming (64 KiB)
    // ------------------------------------------------------------------------
    let stream_64k = &master[..64 * 1024];
    for &chunk_len in &[64usize, 251] {
        let title = format!("SHA-256 Chunked Streaming | 64 KiB in {chunk_len} B chunks");
        runner.group(&title, stream_64k.len(), |g| {
            g.bench("cypherhash", "cypherhash::Sha256 (chunked)", || {
                let mut h = Sha256::new();
                for chunk in black_box(stream_64k).chunks(black_len(chunk_len)) {
                    h.update(black_box(chunk));
                }
                h.finalize()
            });

            g.bench("SHA-256 | sha2", "sha2::Sha256 (chunked)", || {
                let mut h = sha2::Sha256::new();
                for chunk in black_box(stream_64k).chunks(black_len(chunk_len)) {
                    sha2::Digest::update(&mut h, black_box(chunk));
                }
                h.finalize()
            });
        });
    }

    // ------------------------------------------------------------------------
    // 3. SHA-256: Raw Block Compression
    // ------------------------------------------------------------------------
    for &nblocks in BLOCK_COUNTS {
        let (all_blocks, _) = master.as_chunks::<64>();
        let blocks = &all_blocks[..nblocks];
        let bytes = nblocks * 64;

        let mut check_cy = cypherhash::sha256::IV;
        cypherhash::sha256::compress_blocks(&mut check_cy, blocks);
        let mut check_ext = cypherhash::sha256::IV;
        sha2::block_api::compress256(&mut check_ext, blocks);
        assert_eq!(check_cy, check_ext);

        let title = format!(
            "SHA-256 Raw Compress | {nblocks} block(s) ({})",
            format_size(bytes)
        );
        runner.group(&title, bytes, |g| {
            g.bench("cypherhash", "cypherhash::sha256::compress_blocks", || {
                let mut state = black_box(cypherhash::sha256::IV);
                cypherhash::sha256::compress_blocks(&mut state, black_box(blocks));
                state
            });

            g.bench("SHA-256 | sha2", "sha2::block_api::compress256", || {
                let mut state = black_box(cypherhash::sha256::IV);
                sha2::block_api::compress256(&mut state, black_box(blocks));
                state
            });
        });
    }

    // ------------------------------------------------------------------------
    // 4. RIPEMD-160: One-Shot, Streaming & Finalize-Reset across Payload Sizes
    // ------------------------------------------------------------------------
    for &size in PAYLOAD_SIZES {
        let payload = &master[..size];
        let expected = ripemd160(payload);
        assert_eq!(<[u8; 20]>::from(ripemd::Ripemd160::digest(payload)), expected);

        let title = format!("RIPEMD-160 | {}", format_size(size));
        runner.group(&title, size, |g| {
            g.bench("cypherhash", "cypherhash::ripemd160 (one-shot)", || {
                ripemd160(black_box(payload))
            });

            g.bench("cypherhash", "cypherhash::Ripemd160 (stream)", || {
                let mut h = Ripemd160::new();
                h.update(black_box(payload));
                h.finalize()
            });

            let mut cy_reuse = Ripemd160::new();
            g.bench("cypherhash", "cypherhash::Ripemd160 (finalize_reset)", || {
                cy_reuse.update(black_box(payload));
                cy_reuse.finalize_reset()
            });

            g.bench("RIPEMD-160 | ripemd", "ripemd::Ripemd160::digest (one-shot)", || {
                ripemd::Ripemd160::digest(black_box(payload))
            });

            g.bench("RIPEMD-160 | ripemd", "ripemd::Ripemd160 (stream)", || {
                let mut h = ripemd::Ripemd160::new();
                ripemd::Digest::update(&mut h, black_box(payload));
                h.finalize()
            });

            let mut rmd_reuse = ripemd::Ripemd160::new();
            g.bench("RIPEMD-160 | ripemd", "ripemd::Ripemd160 (finalize_reset)", || {
                ripemd::Digest::update(&mut rmd_reuse, black_box(payload));
                rmd_reuse.finalize_reset()
            });
        });
    }

    // ------------------------------------------------------------------------
    // 5. RIPEMD-160: Chunked Streaming (64 KiB)
    // ------------------------------------------------------------------------
    for &chunk_len in &[64usize, 251] {
        let title = format!("RIPEMD-160 Chunked Streaming | 64 KiB in {chunk_len} B chunks");
        runner.group(&title, stream_64k.len(), |g| {
            g.bench("cypherhash", "cypherhash::Ripemd160 (chunked)", || {
                let mut h = Ripemd160::new();
                for chunk in black_box(stream_64k).chunks(black_len(chunk_len)) {
                    h.update(black_box(chunk));
                }
                h.finalize()
            });

            g.bench("RIPEMD-160 | ripemd", "ripemd::Ripemd160 (chunked)", || {
                let mut h = ripemd::Ripemd160::new();
                for chunk in black_box(stream_64k).chunks(black_len(chunk_len)) {
                    ripemd::Digest::update(&mut h, black_box(chunk));
                }
                h.finalize()
            });
        });
    }

    // ------------------------------------------------------------------------
    // 6. RIPEMD-160: Raw Block Compression
    // ------------------------------------------------------------------------
    for &nblocks in BLOCK_COUNTS {
        let (all_blocks, _) = master.as_chunks::<64>();
        let blocks = &all_blocks[..nblocks];
        let core_blocks: Vec<Block<ripemd::block_api::Ripemd160Core>> =
            blocks.iter().map(|&b| Array(b)).collect();
        let bytes = nblocks * 64;

        let title = format!(
            "RIPEMD-160 Raw Compress | {nblocks} block(s) ({})",
            format_size(bytes)
        );
        runner.group(&title, bytes, |g| {
            g.bench("cypherhash", "cypherhash::ripemd160::compress_blocks", || {
                let mut state = black_box(cypherhash::ripemd160::IV);
                cypherhash::ripemd160::compress_blocks(&mut state, black_box(blocks));
                state
            });

            g.bench("RIPEMD-160 | ripemd", "ripemd::Ripemd160Core::update_blocks", || {
                let mut core = black_box(ripemd::block_api::Ripemd160Core::default());
                core.update_blocks(black_box(&core_blocks));
                core
            });
        });
    }

    // ------------------------------------------------------------------------
    // 7. Composite Real-World Hash Pipelines (Bitcoin SHA-256d & HASH160)
    // ------------------------------------------------------------------------
    let header_80 = &master[..80];
    let expected_sha256d = sha256(&sha256(header_80));
    assert_eq!(
        <[u8; 32]>::from(sha2::Sha256::digest(sha2::Sha256::digest(header_80))),
        expected_sha256d
    );
    runner.group("Composite | Bitcoin SHA-256d (80 B header)", 80, |g| {
        g.bench("cypherhash", "cypherhash::sha256(sha256(hdr))", || {
            let first = sha256(black_box(header_80));
            sha256(black_box(&first))
        });

        g.bench("SHA-256d | sha2", "sha2::Sha256(Sha256(hdr))", || {
            let first = sha2::Sha256::digest(black_box(header_80));
            sha2::Sha256::digest(black_box(&first))
        });
    });

    for &pk_len in &[33usize, 65] {
        let pubkey = &master[..pk_len];
        let expected_h160 = ripemd160(&sha256(pubkey));
        assert_eq!(
            <[u8; 20]>::from(ripemd::Ripemd160::digest(sha2::Sha256::digest(pubkey))),
            expected_h160
        );

        let title = format!("Composite | Bitcoin HASH160 ({pk_len} B pubkey)");
        runner.group(&title, pk_len, |g| {
            g.bench("cypherhash", "cypherhash ripemd160(sha256(pk))", || {
                let sha = sha256(black_box(pubkey));
                ripemd160(black_box(&sha))
            });

            g.bench("HASH160 | sha2+ripemd", "ripemd(sha2::Sha256(pk))", || {
                let sha = sha2::Sha256::digest(black_box(pubkey));
                ripemd::Ripemd160::digest(black_box(&sha))
            });
        });
    }

    runner.finish();
}

#[inline(always)]
fn black_len(n: usize) -> usize {
    black_box(n)
}
