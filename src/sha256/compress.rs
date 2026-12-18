//! SHA-256 compression function per NIST FIPS PUB 180-4 §4.1.2, §4.2.2, and §6.2.2.
//!
//! # Microarchitectural Design (AMD64, ARM64, Cortex-M, RISC-V)
//! - **Zero register-shuffle copies**: `rounds_8` permutes `(a..h)` through function arguments
//!   across 8 rounds, mutating only `d` and `h` in place per round and returning all 8 working
//!   variables to their original positions at the end of each octet.
//! - **16-word sliding schedule**: `advance_8` keeps only the active 16-word window (`64` bytes),
//!   avoiding a 256-byte `W[0..64]` buffer. When inlined on 64-bit targets (AMD64, ARM64, RV64),
//!   LLVM promotes the window into scalar SSA registers; when outlined via `step_octet` on
//!   32-bit targets (Cortex-M, RV32), code size stays around ~1.5 KB of Flash and ~100 B of stack.
//! - **Single auditable code path**: Every target executes the exact same `const fn` expressions;
//!   only the inlining threshold of `step_octet` adapts to 32-bit vs 64-bit targets.

/// Initial hash value `H^(0)` (FIPS 180-4 §5.3.3):
/// first 32 bits of the fractional parts of the square roots of the first 8 primes (`2..=19`).
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Round constants `K_0..K_63` (FIPS 180-4 §4.2.2):
/// first 32 bits of the fractional parts of the cube roots of the first 64 primes (`2..=311`).
pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Bitwise choose `Ch(x, y, z) = (x & y) ^ (!x & z)` (FIPS 180-4 §4.1.2).
///
/// Algebraically equivalent form `z ^ (x & (y ^ z))`:
/// - Allows `y ^ z` to execute ahead of critical-path input `x` (`e`).
/// - Avoids an extra bitwise-NOT instruction on base RISC-V (`rv32i`/`rv64i`), while backends
///   with `andn`/`bic` (AMD64 BMI1, ARM64, Cortex-M, RISC-V Zbb) still lower it optimally.
#[inline(always)]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

/// Bitwise majority `Maj(x, y, z) = (x & y) ^ (x & z) ^ (y & z)` (FIPS 180-4 §4.1.2).
///
/// Algebraically equivalent form `(x & (y | z)) | (y & z)`:
/// - Computes `y | z` and `y & z` ahead of critical-path input `x` (`a`).
/// - Reduces 5 bitwise operations to 4.
#[inline(always)]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & (y | z)) | (y & z)
}

/// Upper-case `Σ₀(x) = ROTR²(x) ^ ROTR¹³(x) ^ ROTR²²(x)` (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

/// Upper-case `Σ₁(x) = ROTR⁶(x) ^ ROTR¹¹(x) ^ ROTR²⁵(x)` (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

/// Lower-case `σ₀(x) = ROTR⁷(x) ^ ROTR¹⁸(x) ^ SHR³(x)` (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

/// Lower-case `σ₁(x) = ROTR¹⁷(x) ^ ROTR¹⁹(x) ^ SHR¹⁰(x)` (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Single SHA-256 round (FIPS 180-4 §6.2.2 step 3).
///
/// `h + k + w` is grouped first because `h`, `k`, and `w` are available ahead of `e` and `a`.
/// Only `d` (which becomes `e' = d + T1`) and `h` (which becomes `a' = T1 + T2`) change value,
/// shifting the logical state order to `(h, a, b, c, d, e, f, g)` with zero register moves.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
const fn round(
    a: u32,
    b: u32,
    c: u32,
    d: &mut u32,
    e: u32,
    f: u32,
    g: u32,
    h: &mut u32,
    k: u32,
    w: u32,
) {
    let t1 = h
        .wrapping_add(k)
        .wrapping_add(w)
        .wrapping_add(ch(e, f, g))
        .wrapping_add(big_sigma1(e));
    let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
    *d = d.wrapping_add(t1);
    *h = t1.wrapping_add(t2);
}

/// Executes 8 consecutive SHA-256 rounds (one complete cycle of the 8-word state permutation).
#[inline(always)]
const fn rounds_8(s: &mut [u32; 8], w: &[u32; 8], k: &[u32; 8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
    round(a, b, c, &mut d, e, f, g, &mut h, k[0], w[0]);
    round(h, a, b, &mut c, d, e, f, &mut g, k[1], w[1]);
    round(g, h, a, &mut b, c, d, e, &mut f, k[2], w[2]);
    round(f, g, h, &mut a, b, c, d, &mut e, k[3], w[3]);
    round(e, f, g, &mut h, a, b, c, &mut d, k[4], w[4]);
    round(d, e, f, &mut g, h, a, b, &mut c, k[5], w[5]);
    round(c, d, e, &mut f, g, h, a, &mut b, k[6], w[6]);
    round(b, c, d, &mut e, f, g, h, &mut a, k[7], w[7]);
    *s = [a, b, c, d, e, f, g, h];
}

/// Slides the 16-word schedule window `[W_{t-16}..W_{t-1}]` forward by 8 words, returning
/// `[W_t..W_{t+7}]` per `W_i = W_{i-16} + σ₀(W_{i-15}) + W_{i-7} + σ₁(W_{i-2})`.
#[inline(always)]
const fn advance_8(w: &mut [u32; 16]) -> [u32; 8] {
    let n0 = w[0].wrapping_add(small_sigma0(w[1])).wrapping_add(w[9]).wrapping_add(small_sigma1(w[14]));
    let n1 = w[1].wrapping_add(small_sigma0(w[2])).wrapping_add(w[10]).wrapping_add(small_sigma1(w[15]));
    let n2 = w[2].wrapping_add(small_sigma0(w[3])).wrapping_add(w[11]).wrapping_add(small_sigma1(n0));
    let n3 = w[3].wrapping_add(small_sigma0(w[4])).wrapping_add(w[12]).wrapping_add(small_sigma1(n1));
    let n4 = w[4].wrapping_add(small_sigma0(w[5])).wrapping_add(w[13]).wrapping_add(small_sigma1(n2));
    let n5 = w[5].wrapping_add(small_sigma0(w[6])).wrapping_add(w[14]).wrapping_add(small_sigma1(n3));
    let n6 = w[6].wrapping_add(small_sigma0(w[7])).wrapping_add(w[15]).wrapping_add(small_sigma1(n4));
    let n7 = w[7].wrapping_add(small_sigma0(w[8])).wrapping_add(n0).wrapping_add(small_sigma1(n5));
    *w = [
        w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15],
        n0, n1, n2, n3, n4, n5, n6, n7,
    ];
    [n0, n1, n2, n3, n4, n5, n6, n7]
}

/// Advances the message schedule by 8 words and executes the corresponding 8 compression rounds.
///
/// Inlined on 64-bit targets (enabling full scalar register promotion of `w`) and outlined on
/// 32-bit targets (keeping Cortex-M and RV32 Flash and stack footprints compact).
#[cfg_attr(target_pointer_width = "32", inline(never))]
#[cfg_attr(not(target_pointer_width = "32"), inline(always))]
const fn step_octet(s: &mut [u32; 8], w: &mut [u32; 16], k: &[u32; 8]) {
    let next_w = advance_8(w);
    rounds_8(s, &next_w, k);
}

/// Decodes a 64-byte block into 16 big-endian 32-bit words (`W_0..W_15`, FIPS 180-4 §6.2.2 step 1).
#[inline(always)]
const fn decode_block(block: &[u8; 64]) -> [u32; 16] {
    let (c, _) = block.as_chunks::<4>();
    [
        u32::from_be_bytes(c[0]),
        u32::from_be_bytes(c[1]),
        u32::from_be_bytes(c[2]),
        u32::from_be_bytes(c[3]),
        u32::from_be_bytes(c[4]),
        u32::from_be_bytes(c[5]),
        u32::from_be_bytes(c[6]),
        u32::from_be_bytes(c[7]),
        u32::from_be_bytes(c[8]),
        u32::from_be_bytes(c[9]),
        u32::from_be_bytes(c[10]),
        u32::from_be_bytes(c[11]),
        u32::from_be_bytes(c[12]),
        u32::from_be_bytes(c[13]),
        u32::from_be_bytes(c[14]),
        u32::from_be_bytes(c[15]),
    ]
}

/// Compresses a single 64-byte message block into `state` per FIPS 180-4 §6.2.2.
///
/// Marked `#[inline(never)]` so that multi-block loops do not hoist 64 `K` immediates across
/// block iterations (which would otherwise spill to the stack on RISC-V) or over-unroll the
/// outer loop past L1 instruction-cache budgets.
#[inline(never)]
pub const fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let (ko, _) = K.as_chunks::<8>();
    let prev = *state;
    let mut s = prev;
    let mut w = decode_block(block);

    let w0 = [w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]];
    let w1 = [w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]];
    rounds_8(&mut s, &w0, &ko[0]);
    rounds_8(&mut s, &w1, &ko[1]);
    step_octet(&mut s, &mut w, &ko[2]);
    step_octet(&mut s, &mut w, &ko[3]);
    step_octet(&mut s, &mut w, &ko[4]);
    step_octet(&mut s, &mut w, &ko[5]);
    step_octet(&mut s, &mut w, &ko[6]);
    step_octet(&mut s, &mut w, &ko[7]);

    s[0] = s[0].wrapping_add(prev[0]);
    s[1] = s[1].wrapping_add(prev[1]);
    s[2] = s[2].wrapping_add(prev[2]);
    s[3] = s[3].wrapping_add(prev[3]);
    s[4] = s[4].wrapping_add(prev[4]);
    s[5] = s[5].wrapping_add(prev[5]);
    s[6] = s[6].wrapping_add(prev[6]);
    s[7] = s[7].wrapping_add(prev[7]);
    *state = s;
}

/// Compresses a slice of 64-byte blocks sequentially into `state`.
#[inline]
pub const fn compress_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let mut i = 0;
    while i < blocks.len() {
        compress_block(state, &blocks[i]);
        i += 1;
    }
}
