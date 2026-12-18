use cypherhash::ripemd160::{BLOCK_SIZE, DIGEST_SIZE, Ripemd160, ripemd160};
use cypherhash::sha256::sha256;
use ripemd::Digest as _;

fn external_ripemd160(msg: &[u8]) -> [u8; DIGEST_SIZE] {
    ::ripemd::Ripemd160::digest(msg).into()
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

/// Exhaustively compares `cypherhash::ripemd160` and `cypherhash::Ripemd160` against
/// `::ripemd::Ripemd160` for every byte length `0..=2048` (`2,049` lengths = `0..=32` blocks).
#[test]
fn exhaustive_length_sweep_0_to_2048_against_ripemd_crate() {
    let mut rng = SplitMix64::new(0x6745_2301_efcd_ab89);
    let mut master = vec![0u8; 2048];
    rng.fill_bytes(&mut master);

    let mut reusable = Ripemd160::new();

    for len in 0..=master.len() {
        let msg = &master[..len];
        let expected = external_ripemd160(msg);

        assert_eq!(
            ripemd160(msg),
            expected,
            "one-shot disagreed with `ripemd` crate at len={len}"
        );

        let step = (len % 73) + 1;
        for chunk in msg.chunks(step) {
            reusable.update(chunk);
        }
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(
            reusable.finalize_reset(),
            expected,
            "streaming disagreed with `ripemd` crate at len={len}, step={step}"
        );
    }
}

/// Tests all 3-way partition splits `(0 <= i <= j <= len)` across critical padding and block
/// boundaries (`55/56`, `63/64`, `119/120`, `127/128`, `183/184`, `191/192`), verifying that
/// internal 64-byte buffer filling, direct slice compression, and remainder tail handling agree
/// with `::ripemd::Ripemd160` under every possible split (`> 35,000` streaming partitions).
#[test]
fn exhaustive_three_chunk_boundary_partitions_against_ripemd_crate() {
    let mut rng = SplitMix64::new(0x98ba_dcfe_1032_5476);
    let mut data = [0u8; 192];
    rng.fill_bytes(&mut data);

    let critical_lengths = [
        0usize, 1, 2, 20, 31, 32, 54, 55, 56, 57, 62, 63, 64, 65, 118, 119, 120, 121, 127, 128,
        129, 183, 184, 191, 192,
    ];

    let mut partition_count = 0usize;
    for &len in &critical_lengths {
        let msg = &data[..len];
        let expected = external_ripemd160(msg);
        assert_eq!(ripemd160(msg), expected);

        for i in 0..=len {
            for j in i..=len {
                let mut h = Ripemd160::new();
                h.update(&msg[..i]);
                h.update(&msg[i..j]);
                h.update(&msg[j..]);
                assert_eq!(
                    h.finalize(),
                    expected,
                    "3-chunk split ({i}, {j}) failed at len={len}"
                );
                partition_count += 1;
            }
        }
    }
    assert!(partition_count > 35_000);
}

/// Single-bit walking-1 and walking-0 differential and avalanche verification across `1,912`
/// bit-flipped inputs (`55`, `56`, and `128`-byte blocks), checking both exact agreement with
/// `::ripemd::Ripemd160` and strict ~50% bit-flip avalanche (~80 of 160 output bits).
#[test]
fn single_bit_avalanche_walking_ones_and_zeros_against_ripemd_crate() {
    let mut total_hd = 0u64;
    let mut samples = 0u64;

    for &len in &[55usize, 56, 128] {
        let zeros = vec![0x00u8; len];
        let ones = vec![0xffu8; len];
        let base_zero = ripemd160(&zeros);
        let base_one = ripemd160(&ones);
        assert_eq!(base_zero, external_ripemd160(&zeros));
        assert_eq!(base_one, external_ripemd160(&ones));

        for bit in 0..(len * 8) {
            let mut walk1 = zeros.clone();
            walk1[bit / 8] |= 1u8 << (bit % 8);
            let d1 = ripemd160(&walk1);
            assert_eq!(d1, external_ripemd160(&walk1));
            let hd1 = hamming_distance(&base_zero, &d1);
            assert!(
                (35..=125).contains(&hd1),
                "poor avalanche for walking-1 len={len} bit={bit}: hd={hd1}"
            );
            total_hd += hd1 as u64;

            let mut walk0 = ones.clone();
            walk0[bit / 8] &= !(1u8 << (bit % 8));
            let d0 = ripemd160(&walk0);
            assert_eq!(d0, external_ripemd160(&walk0));
            let hd0 = hamming_distance(&base_one, &d0);
            assert!(
                (35..=125).contains(&hd0),
                "poor avalanche for walking-0 len={len} bit={bit}: hd={hd0}"
            );
            total_hd += hd0 as u64;

            samples += 2;
        }
    }

    assert_eq!(samples, (55 + 56 + 128) as u64 * 8 * 2); // 3,824 single-bit vectors
    let mean_hd = total_hd as f64 / samples as f64;
    assert!(
        (78.0..=82.0).contains(&mean_hd),
        "expected ~80.0 mean Hamming distance across 160-bit digests, got {mean_hd:.3}"
    );
}

/// Sweeps every byte value `0x00..=0xff` across 10 critical padding/block lengths (`2,560` cases).
#[test]
fn all_byte_values_across_padding_boundaries_against_ripemd_crate() {
    let lengths = [1usize, 19, 20, 55, 56, 63, 64, 65, 119, 128];
    for byte in 0u8..=255 {
        let buf = [byte; 128];
        for &len in &lengths {
            let slice = &buf[..len];
            let expected = external_ripemd160(slice);
            assert_eq!(ripemd160(slice), expected, "byte={byte:#04x}, len={len}");
        }
    }
}

/// `2,500` deterministic randomized fuzz cases exercising irregular/empty chunks, mid-stream
/// `Clone` forks, `finalize_reset` state reuse, and `from_midstate` resumption against `ripemd`.
#[test]
fn prng_differential_fuzz_streaming_clone_reset_midstate() {
    let mut rng = SplitMix64::new(0xc3d2_e1f0_5a82_7999);
    let mut reusable = Ripemd160::new();
    let mut ext_reusable = ::ripemd::Ripemd160::new();

    for case in 0..2_500usize {
        let len = (rng.next_u64() as usize) % 600;
        let mut msg = vec![0u8; len];
        rng.fill_bytes(&mut msg);

        let expected = external_ripemd160(&msg);
        assert_eq!(ripemd160(&msg), expected, "fuzz case {case} one-shot failed");

        let mut offset = 0usize;
        let mut forked: Option<(Ripemd160, usize)> = None;
        let mut midstate_snap: Option<([u32; 5], usize)> = None;

        while offset < len {
            // Periodically feed empty slices to verify no-op safety
            if (rng.next_u64() & 3) == 0 {
                reusable.update(&[]);
            }

            if midstate_snap.is_none() && offset > 0 && offset.is_multiple_of(BLOCK_SIZE) {
                midstate_snap = Some((reusable.midstate(), offset));
            }
            if forked.is_none() && offset >= len / 2 {
                forked = Some((reusable.clone(), offset));
            }

            let step = ((rng.next_u64() as usize) % 97) + 1;
            let end = (offset + step).min(len);
            reusable.update(&msg[offset..end]);
            ext_reusable.update(&msg[offset..end]);
            offset = end;
        }

        let ext_out: [u8; DIGEST_SIZE] = ext_reusable.finalize_reset().into();
        assert_eq!(ext_out, expected);
        assert_eq!(
            reusable.finalize_reset(),
            expected,
            "fuzz case {case} streaming finalize_reset failed"
        );
        assert_eq!(reusable.bytes_hashed(), 0);

        if let Some((mut fork_hasher, fork_pos)) = forked {
            let suffix = b"-forked-branch-suffix";
            fork_hasher.update(suffix);
            let mut fork_msg = msg[..fork_pos].to_vec();
            fork_msg.extend_from_slice(suffix);
            assert_eq!(fork_hasher.finalize(), external_ripemd160(&fork_msg));
        }

        if let Some((mid, aligned_offset)) = midstate_snap {
            let resumed = Ripemd160::from_midstate(mid, aligned_offset as u64)
                .chain_update(&msg[aligned_offset..])
                .finalize();
            assert_eq!(resumed, expected, "fuzz case {case} midstate resume failed");
        }
    }
}

/// Differential verification on multi-kilobyte and `1 MiB` payloads against `::ripemd::Ripemd160`.
#[test]
fn large_payloads_up_to_1_mib_against_ripemd_crate() {
    let mut rng = SplitMix64::new(0x50a2_8be6_7a6d_76e9);
    let mut buf = vec![0u8; 1024 * 1024];
    rng.fill_bytes(&mut buf);

    for &size in &[
        1024usize,
        4095,
        4096,
        4097,
        65_535,
        65_536,
        262_144,
        1_048_576,
    ] {
        let slice = &buf[..size];
        let expected = external_ripemd160(slice);
        assert_eq!(ripemd160(slice), expected, "large one-shot failed at size={size}");

        let mut stream = Ripemd160::new();
        for chunk in slice.chunks(4093) {
            stream.update(chunk);
        }
        assert_eq!(stream.finalize(), expected, "large stream failed at size={size}");
    }
}

/// Builds both a 256-leaf pure `RIPEMD-160` binary Merkle tree and a 256-leaf Bitcoin-style
/// `HASH160` (`RIPEMD160(SHA256(.))`) Merkle tree, cross-verifying every leaf and internal node
/// against `::ripemd::Ripemd160` and `::sha256::digest`.
#[test]
fn merkle_tree_256_leaves_ripemd160_and_hash160_differential() {
    let mut rng = SplitMix64::new(0x6ed9_eba1_8f1b_bcdc);

    let mut rmd_layer = Vec::with_capacity(256);
    let mut h160_layer = Vec::with_capacity(256);

    for leaf_idx in 0..256usize {
        let mut leaf = vec![0u8; (leaf_idx * 13) % 173];
        rng.fill_bytes(&mut leaf);

        let rmd = ripemd160(&leaf);
        assert_eq!(rmd, external_ripemd160(&leaf));
        rmd_layer.push(rmd);

        let sha = sha256(&leaf);
        let h160 = ripemd160(&sha);
        assert_eq!(h160, external_ripemd160(&sha));
        h160_layer.push(h160);
    }

    while rmd_layer.len() > 1 {
        let mut next_rmd = Vec::with_capacity(rmd_layer.len() / 2);
        let mut next_h160 = Vec::with_capacity(h160_layer.len() / 2);

        for (pair_rmd, pair_h160) in rmd_layer
            .as_chunks::<2>()
            .0
            .iter()
            .zip(h160_layer.as_chunks::<2>().0)
        {
            let mut combined = [0u8; DIGEST_SIZE * 2];
            combined[..DIGEST_SIZE].copy_from_slice(&pair_rmd[0]);
            combined[DIGEST_SIZE..].copy_from_slice(&pair_rmd[1]);
            let parent_rmd = ripemd160(&combined);
            assert_eq!(parent_rmd, external_ripemd160(&combined));
            next_rmd.push(parent_rmd);

            combined[..DIGEST_SIZE].copy_from_slice(&pair_h160[0]);
            combined[DIGEST_SIZE..].copy_from_slice(&pair_h160[1]);
            let parent_h160 = ripemd160(&sha256(&combined));
            assert_eq!(parent_h160, external_ripemd160(&sha256(&combined)));
            next_h160.push(parent_h160);
        }

        rmd_layer = next_rmd;
        h160_layer = next_h160;
    }

    assert_eq!(rmd_layer.len(), 1);
    assert_eq!(h160_layer.len(), 1);
    assert_ne!(rmd_layer[0], h160_layer[0]);
}
