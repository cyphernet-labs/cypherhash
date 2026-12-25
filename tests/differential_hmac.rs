//! Extensive differential test suite comparing `cypherhash::hmac` (`HmacSha256`, `HmacSha3_256`,
//! `HmacRipemd160`, `Hmac<H>`, `hmac_sha256`, `hmac_sha3_256`, `hmac_ripemd160`) against RustCrypto
//! `hmac` (`Hmac`, `HmacReset`, `SimpleHmac`, `SimpleHmacReset`) with `sha2`, `sha3`, and `ripemd`
//! across >50,000 key-length, message-length, 3-chunk streaming boundary, byte-pattern,
//! bit-avalanche, and PRNG-fuzzed cases.

use cypherhash::hmac::{
    Hmac, HmacRipemd160, HmacSha3_256, HmacSha256, hmac, hmac_ripemd160, hmac_sha3_256,
    hmac_sha256, verify_hmac_ripemd160, verify_hmac_sha3_256, verify_hmac_sha256,
};
use cypherhash::{Ripemd160, Sha3_256, Sha256};
use hmac::digest::Reset;
use hmac::{HmacReset, KeyInit, Mac, SimpleHmac, SimpleHmacReset};

type RefHmacSha256 = hmac::Hmac<sha2::Sha256>;
type RefHmacRipemd160 = hmac::Hmac<ripemd::Ripemd160>;
type RefSimpleSha256 = SimpleHmac<sha2::Sha256>;
type RefSimpleSha3_256 = SimpleHmac<sha3::Sha3_256>;
type RefSimpleRipemd160 = SimpleHmac<ripemd::Ripemd160>;
type RefResetSha256 = HmacReset<sha2::Sha256>;
type RefResetSha3_256 = SimpleHmacReset<sha3::Sha3_256>;
type RefResetRipemd160 = HmacReset<ripemd::Ripemd160>;

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

fn ref_sha256_tag(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <RefHmacSha256 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn ref_sha3_256_tag(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <RefSimpleSha3_256 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn ref_ripemd160_tag(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut mac = <RefHmacRipemd160 as KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

// ============================================================================
// 1. Key-Length (`0..=256`) x Boundary Message-Length Cartesian Matrix (14,649 cases)
// ============================================================================

#[test]
fn differential_key_len_0_to_256_cartesian_boundary_sweep() {
    let mut rng = SplitMix64::new(0x2104_0198_2026_0001);
    let mut key_pool = [0u8; 256];
    let mut msg_pool = [0u8; 256];
    rng.fill_bytes(&mut key_pool);
    rng.fill_bytes(&mut msg_pool);

    let msg_lengths = [
        0usize, 1, 20, 32, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 135, 136, 137, 256,
    ];

    for klen in 0..=256 {
        let key = &key_pool[..klen];
        let mut s256 = HmacSha256::new(key);
        let mut s3 = HmacSha3_256::new(key);
        let mut r160 = HmacRipemd160::new(key);

        for &mlen in &msg_lengths {
            let msg = &msg_pool[..mlen];
            let exp256 = ref_sha256_tag(key, msg);
            let exp3 = ref_sha3_256_tag(key, msg);
            let exp160 = ref_ripemd160_tag(key, msg);

            assert_eq!(hmac_sha256(key, msg), exp256, "sha256 klen={klen} mlen={mlen}");
            assert_eq!(hmac_sha3_256(key, msg), exp3, "sha3_256 klen={klen} mlen={mlen}");
            assert_eq!(
                hmac_ripemd160(key, msg),
                exp160,
                "ripemd160 klen={klen} mlen={mlen}"
            );

            s256.update(msg);
            assert_eq!(s256.finalize_reset(), exp256);

            s3.update(msg);
            assert_eq!(s3.finalize_reset(), exp3);

            r160.update(msg);
            assert_eq!(r160.finalize_reset(), exp160);
        }
    }
}

// ============================================================================
// 2. Exhaustive Message Lengths `0..=2048` Across 6 Key Regimes (36,882 cases)
// ============================================================================

#[test]
fn differential_message_lengths_0_to_2048_all_key_regimes() {
    let mut rng = SplitMix64::new(0x2104_0198_2026_0002);
    let mut msg_buf = vec![0u8; 2048];
    rng.fill_bytes(&mut msg_buf);

    let mut k_short = [0u8; 27];
    let mut k_exact = [0u8; 64];
    let mut k_long = [0u8; 131];
    let mut k_sha3_exact = [0u8; 136];
    let mut k_sha3_long = [0u8; 137];
    rng.fill_bytes(&mut k_short);
    rng.fill_bytes(&mut k_exact);
    rng.fill_bytes(&mut k_long);
    rng.fill_bytes(&mut k_sha3_exact);
    rng.fill_bytes(&mut k_sha3_long);

    let key_regimes: &[&[u8]] = &[b"", &k_short, &k_exact, &k_long, &k_sha3_exact, &k_sha3_long];

    for &key in key_regimes {
        let mut s256 = HmacSha256::new(key);
        let mut s3 = HmacSha3_256::new(key);
        let mut r160 = HmacRipemd160::new(key);
        let mut ref_reset_256 = <RefResetSha256 as KeyInit>::new_from_slice(key).unwrap();
        let mut ref_reset_3 = <RefResetSha3_256 as KeyInit>::new_from_slice(key).unwrap();
        let mut ref_reset_160 = <RefResetRipemd160 as KeyInit>::new_from_slice(key).unwrap();

        for len in 0..=2048 {
            let msg = &msg_buf[..len];

            Mac::update(&mut ref_reset_256, msg);
            let exp256: [u8; 32] = ref_reset_256.finalize_reset().into_bytes().into();

            Mac::update(&mut ref_reset_3, msg);
            let exp3: [u8; 32] = ref_reset_3.finalize_reset().into_bytes().into();

            Mac::update(&mut ref_reset_160, msg);
            let exp160: [u8; 20] = ref_reset_160.finalize_reset().into_bytes().into();

            assert_eq!(hmac_sha256(key, msg), exp256, "one-shot sha256 k={} len={len}", key.len());
            assert_eq!(hmac_sha3_256(key, msg), exp3, "one-shot sha3_256 k={} len={len}", key.len());
            assert_eq!(
                hmac_ripemd160(key, msg),
                exp160,
                "one-shot ripemd160 k={} len={len}",
                key.len()
            );

            s256.update(msg);
            assert_eq!(s256.finalize_reset(), exp256);

            s3.update(msg);
            assert_eq!(s3.finalize_reset(), exp3);

            r160.update(msg);
            assert_eq!(r160.finalize_reset(), exp160);
        }
    }
}

// ============================================================================
// 3. Exhaustive 3-Chunk Streaming Boundary Partitions (>22,000 splits)
// ============================================================================

#[test]
fn differential_exhaustive_three_chunk_boundary_splits() {
    let mut rng = SplitMix64::new(0x2104_0198_2026_0003);
    let mut key = [0u8; 71];
    let mut buf = [0u8; 130];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut buf);

    let boundary_lengths = [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129];
    let mut s256 = HmacSha256::new(&key);
    let mut s3 = HmacSha3_256::new(&key);
    let mut r160 = HmacRipemd160::new(&key);
    let mut split_count = 0usize;

    for &len in &boundary_lengths {
        let msg = &buf[..len];
        let exp256 = ref_sha256_tag(&key, msg);
        let exp3 = ref_sha3_256_tag(&key, msg);
        let exp160 = ref_ripemd160_tag(&key, msg);

        for i in 0..=len {
            for j in i..=len {
                let (c0, c1, c2) = (&msg[..i], &msg[i..j], &msg[j..]);

                s256.update(c0);
                s256.update(c1);
                s256.update(c2);
                assert_eq!(s256.finalize_reset(), exp256, "sha256 split ({i}, {j}) len={len}");

                s3.update(c0);
                s3.update(c1);
                s3.update(c2);
                assert_eq!(s3.finalize_reset(), exp3, "sha3_256 split ({i}, {j}) len={len}");

                r160.update(c0);
                r160.update(c1);
                r160.update(c2);
                assert_eq!(r160.finalize_reset(), exp160, "ripemd160 split ({i}, {j}) len={len}");

                split_count += 3;
            }
        }
    }

    assert!(split_count > 22_000);
}

// ============================================================================
// 4. All-Byte-Value (`0x00..=0xff`) Key & Message Boundary Patterns (6,144 cases)
// ============================================================================

#[test]
fn differential_all_byte_values_key_and_message_boundaries() {
    for b in 0u8..=u8::MAX {
        for &len in &[55usize, 56, 63, 64, 65, 135, 136, 137] {
            let key = vec![b; len];
            let msg = vec![b.wrapping_add(0x5a); len];

            let mut simple256 = <RefSimpleSha256 as KeyInit>::new_from_slice(&key).unwrap();
            simple256.update(&msg);
            let exp256: [u8; 32] = simple256.finalize().into_bytes().into();

            let mut simple3 = <RefSimpleSha3_256 as KeyInit>::new_from_slice(&key).unwrap();
            simple3.update(&msg);
            let exp3: [u8; 32] = simple3.finalize().into_bytes().into();

            let mut simple160 = <RefSimpleRipemd160 as KeyInit>::new_from_slice(&key).unwrap();
            simple160.update(&msg);
            let exp160: [u8; 20] = simple160.finalize().into_bytes().into();

            assert_eq!(hmac_sha256(&key, &msg), exp256);
            assert_eq!(hmac_sha3_256(&key, &msg), exp3);
            assert_eq!(hmac_ripemd160(&key, &msg), exp160);
        }
    }
}

// ============================================================================
// 5. Walking-1 / Walking-0 Key & Message Avalanche Tests (>2,000 cases)
// ============================================================================

#[test]
fn differential_walking_bit_avalanche_key_and_message() {
    let base_key = [0x5au8; 65];
    let base_msg = [0xa5u8; 65];
    let base_tag256 = hmac_sha256(&base_key, &base_msg);
    let base_tag3 = hmac_sha3_256(&base_key, &base_msg);
    let base_tag160 = hmac_ripemd160(&base_key, &base_msg);

    let mut total_hamming_256 = 0u64;
    let mut total_hamming_3 = 0u64;
    let mut total_hamming_160 = 0u64;
    let mut samples = 0u64;

    // Flip every single bit of the 65-byte key (520 bits) and every bit of the 65-byte message (520 bits).
    for bit in 0..(65 * 8) {
        let mut k_flip = base_key;
        k_flip[bit / 8] ^= 1u8 << (bit % 8);
        let t256_k = hmac_sha256(&k_flip, &base_msg);
        let t3_k = hmac_sha3_256(&k_flip, &base_msg);
        let t160_k = hmac_ripemd160(&k_flip, &base_msg);
        assert_eq!(t256_k, ref_sha256_tag(&k_flip, &base_msg));
        assert_eq!(t3_k, ref_sha3_256_tag(&k_flip, &base_msg));
        assert_eq!(t160_k, ref_ripemd160_tag(&k_flip, &base_msg));
        assert_ne!(t256_k, base_tag256);
        assert_ne!(t3_k, base_tag3);
        assert_ne!(t160_k, base_tag160);

        let mut m_flip = base_msg;
        m_flip[bit / 8] ^= 1u8 << (bit % 8);
        let t256_m = hmac_sha256(&base_key, &m_flip);
        let t3_m = hmac_sha3_256(&base_key, &m_flip);
        let t160_m = hmac_ripemd160(&base_key, &m_flip);
        assert_eq!(t256_m, ref_sha256_tag(&base_key, &m_flip));
        assert_eq!(t3_m, ref_sha3_256_tag(&base_key, &m_flip));
        assert_eq!(t160_m, ref_ripemd160_tag(&base_key, &m_flip));
        assert_ne!(t256_m, base_tag256);
        assert_ne!(t3_m, base_tag3);
        assert_ne!(t160_m, base_tag160);

        for i in 0..32 {
            total_hamming_256 += (t256_k[i] ^ base_tag256[i]).count_ones() as u64;
            total_hamming_256 += (t256_m[i] ^ base_tag256[i]).count_ones() as u64;
            total_hamming_3 += (t3_k[i] ^ base_tag3[i]).count_ones() as u64;
            total_hamming_3 += (t3_m[i] ^ base_tag3[i]).count_ones() as u64;
        }
        for i in 0..20 {
            total_hamming_160 += (t160_k[i] ^ base_tag160[i]).count_ones() as u64;
            total_hamming_160 += (t160_m[i] ^ base_tag160[i]).count_ones() as u64;
        }
        samples += 2;
    }

    let mean_256 = total_hamming_256 as f64 / samples as f64;
    let mean_3 = total_hamming_3 as f64 / samples as f64;
    let mean_160 = total_hamming_160 as f64 / samples as f64;
    assert!(
        (124.0..=132.0).contains(&mean_256),
        "unexpected HMAC-SHA-256 mean bit avalanche: {mean_256}"
    );
    assert!(
        (124.0..=132.0).contains(&mean_3),
        "unexpected HMAC-SHA3-256 mean bit avalanche: {mean_3}"
    );
    assert!(
        (76.0..=84.0).contains(&mean_160),
        "unexpected HMAC-RIPEMD-160 mean bit avalanche: {mean_160}"
    );
}

// ============================================================================
// 6. 2,500 Deterministic PRNG Fuzz Cases (Streaming, Forks, Reset, Midstates)
// ============================================================================

#[test]
fn differential_prng_fuzz_2500_stateful_streams() {
    let mut rng = SplitMix64::new(0x2104_0198_2026_0006);
    let mut key_scratch = vec![0u8; 300];
    let mut msg_scratch = vec![0u8; 4096];

    for case in 0..2_500usize {
        let klen = rng.range(301);
        let mlen = rng.range(4097);
        rng.fill_bytes(&mut key_scratch[..klen]);
        rng.fill_bytes(&mut msg_scratch[..mlen]);
        let key = &key_scratch[..klen];
        let msg = &msg_scratch[..mlen];

        let exp256 = ref_sha256_tag(key, msg);
        let exp3 = ref_sha3_256_tag(key, msg);
        let exp160 = ref_ripemd160_tag(key, msg);

        assert_eq!(hmac_sha256(key, msg), exp256, "fuzz #{case} one-shot sha256");
        assert_eq!(hmac_sha3_256(key, msg), exp3, "fuzz #{case} one-shot sha3_256");
        assert_eq!(hmac_ripemd160(key, msg), exp160, "fuzz #{case} one-shot ripemd160");
        assert_eq!(hmac::<Sha256>(key, msg), exp256);
        assert_eq!(hmac::<Sha3_256>(key, msg), exp3);
        assert_eq!(hmac::<Ripemd160>(key, msg), exp160);
        assert!(verify_hmac_sha256(key, msg, &exp256));
        assert!(verify_hmac_sha3_256(key, msg, &exp3));
        assert!(verify_hmac_ripemd160(key, msg, &exp160));

        let mut s256 = HmacSha256::new(key);
        let mut g256 = Hmac::<Sha256>::new(key);
        let mut s3 = HmacSha3_256::new(key);
        let mut g3 = Hmac::<Sha3_256>::new(key);
        let mut s160 = HmacRipemd160::new(key);
        let mut g160 = Hmac::<Ripemd160>::new(key);

        let mut pos = 0;
        let mut forked_256 = None;
        let mut forked_3 = None;
        let mut forked_160 = None;
        let mut fork_pos = 0;

        while pos < mlen {
            if rng.range(5) == 0 {
                s256.update(b"");
                s3.update(b"");
                s160.update(b"");
            }
            if forked_256.is_none() && pos >= mlen / 2 {
                forked_256 = Some(s256.clone());
                forked_3 = Some(s3.clone());
                forked_160 = Some(s160.clone());
                fork_pos = pos;
            }
            let step = (rng.range(257) + 1).min(mlen - pos);
            let slice = &msg[pos..pos + step];
            s256.update(slice);
            g256.update(slice);
            s3.update(slice);
            g3.update(slice);
            s160.update(slice);
            g160.update(slice);
            pos += step;
        }

        assert_eq!(s256.bytes_hashed(), mlen as u64);
        assert_eq!(s3.bytes_hashed(), mlen as u64);
        assert_eq!(s160.bytes_hashed(), mlen as u64);
        assert_eq!(s256.finalize_reset(), exp256);
        assert_eq!(g256.finalize_reset(), exp256);
        assert_eq!(s3.finalize_reset(), exp3);
        assert_eq!(g3.finalize_reset(), exp3);
        assert_eq!(s160.finalize_reset(), exp160);
        assert_eq!(g160.finalize_reset(), exp160);

        // Reuse after `finalize_reset` on reversed slice!
        let rev_len = mlen.min(193);
        let tail = &msg[mlen - rev_len..];
        let mut ref_r256 = <RefResetSha256 as KeyInit>::new_from_slice(key).unwrap();
        Reset::reset(&mut ref_r256);
        Mac::update(&mut ref_r256, tail);
        let exp_tail_256: [u8; 32] = ref_r256.finalize().into_bytes().into();
        s256.update(tail);
        assert_eq!(s256.finalize(), exp_tail_256);

        let mut ref_r3 = <RefResetSha3_256 as KeyInit>::new_from_slice(key).unwrap();
        Reset::reset(&mut ref_r3);
        Mac::update(&mut ref_r3, tail);
        let exp_tail_3: [u8; 32] = ref_r3.finalize().into_bytes().into();
        s3.update(tail);
        assert_eq!(s3.finalize(), exp_tail_3);

        let mut ref_r160 = <RefResetRipemd160 as KeyInit>::new_from_slice(key).unwrap();
        Reset::reset(&mut ref_r160);
        Mac::update(&mut ref_r160, tail);
        let exp_tail_160: [u8; 20] = ref_r160.finalize().into_bytes().into();
        s160.update(tail);
        assert_eq!(s160.finalize(), exp_tail_160);

        if let (Some(f256), Some(f3), Some(f160)) = (forked_256, forked_3, forked_160) {
            assert_eq!(f256.finalize(), ref_sha256_tag(key, &msg[..fork_pos]));
            assert_eq!(f3.finalize(), ref_sha3_256_tag(key, &msg[..fork_pos]));
            assert_eq!(f160.finalize(), ref_ripemd160_tag(key, &msg[..fork_pos]));
        }
    }
}

// ============================================================================
// 7. Large Multi-Block Payloads (`1 KiB ..= 1 MiB`)
// ============================================================================

#[test]
fn differential_large_payloads_up_to_1_mib() {
    let mut rng = SplitMix64::new(0x2104_0198_2026_0007);
    let mut payload = vec![0u8; 1024 * 1024];
    rng.fill_bytes(&mut payload);

    let key = b"large-payload-differential-key-across-64-byte-boundary-0123456789abcdef";

    for &size in &[1024usize, 65_536, 262_144, 1_048_576] {
        let data = &payload[..size];
        assert_eq!(hmac_sha256(key, data), ref_sha256_tag(key, data));
        assert_eq!(hmac_sha3_256(key, data), ref_sha3_256_tag(key, data));
        assert_eq!(hmac_ripemd160(key, data), ref_ripemd160_tag(key, data));
    }
}
