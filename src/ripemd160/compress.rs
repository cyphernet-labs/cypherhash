//! RIPEMD-160 compression function per Dobbertin, Bosselaers, and Preneel (AB-9601, 1996)
//! and ISO/IEC 10118-3.
//!
//! # Microarchitectural Design (AMD64, ARM64, Cortex-M, RISC-V)
//! - **Dual-line lockstep ILP**: RIPEMD-160 evaluates two independent 80-step chains (`Left` and
//!   `Right`) over the same 16 little-endian message words `X[0..16]`. Executing Left and Right
//!   steps back-to-back inside `dual_pentad` exposes both dependency chains simultaneously to
//!   superscalar out-of-order schedulers (AMD64, ARM64) and dual-issue in-order pipelines
//!   (Cortex-M7, RISC-V SiFive U74), nearly doubling IPC without spilling the 10 state words.
//! - **Zero register-shuffle copies**: Every 5 steps (`dual_pentad`) permutes `(a, b, c, d, e)`
//!   through function arguments and returns all 5 state variables to their original positions
//!   in place—eliminating all 640 register-move instructions across the 160 step operations,
//!   including across 16-step round boundaries (`80 = 16 * 5`).
//! - **Critical-path shortening**: In each step, `(a + x + k)` and the early sub-expressions of
//!   `f1..f5` over `(c, d)` evaluate ahead of critical-path input `b`, using hardware `orn`/`bic`
//!   (`andn`) where available.
//! - **Single auditable code path**: Every target executes the exact same `const fn` expressions;
//!   only the inlining threshold of `dual_pentad` adapts to 32-bit vs 64-bit targets to keep
//!   Cortex-M and RV32 Flash and stack footprints compact.

/// Initial hash value `h_0..h_4` (ISO/IEC 10118-3 / AB-9601):
/// five 32-bit little-endian words (`01 23 45 67 | 89 ab cd ef | fe dc ba 98 | 76 54 32 10 | f0 e1 d2 c3`).
pub const IV: [u32; 5] = [
    0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0,
];

/// Left-line round constants `K_0..K_4` (AB-9601):
/// `0` followed by `floor(2^30 * sqrt(p))` for `p in [2, 3, 5, 7]`.
pub const KL: [u32; 5] = [
    0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e,
];

/// Right-line round constants `K'_0..K'_4` (AB-9601):
/// `floor(2^30 * cbrt(p))` for `p in [2, 3, 5, 7]` followed by `0`.
pub const KR: [u32; 5] = [
    0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000,
];

/// Left-line message word schedule `r[0..80]` (5 rounds of 16 steps):
/// round `n` (`0..5`) applies the AB-9601 permutation `rho^n` to `0..16`.
pub const RL: [u8; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

/// Right-line message word schedule `r'[0..80]` (5 rounds of 16 steps):
/// round `n` (`0..5`) applies `rho^n` to `pi(i) = (9 * i + 5) mod 16`.
pub const RR: [u8; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

/// Left-line left-rotation counts `s[0..80]` (5 rounds of 16 steps).
pub const SL: [u8; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

/// Right-line left-rotation counts `s'[0..80]` (5 rounds of 16 steps).
pub const SR: [u8; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

/// Boolean function `f_1(x, y, z) = x ^ y ^ z` (Left round 1, Right round 5).
///
/// Grouping `y ^ z` allows `(c ^ d)` to execute ahead of critical-path input `x` (`b`).
#[inline(always)]
const fn f1(x: u32, y: u32, z: u32) -> u32 {
    x ^ (y ^ z)
}

/// Boolean function `f_2(x, y, z) = (x & y) | (!x & z)` (Left round 2, Right round 4).
///
/// Algebraically equivalent form `z ^ (x & (y ^ z))` evaluates `y ^ z` ahead of `x` (`b`) and
/// avoids a bitwise-NOT instruction on base RISC-V (`rv32i`/`rv64i`) and non-BMI1 AMD64.
#[inline(always)]
const fn f2(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

/// Boolean function `f_3(x, y, z) = (x | !y) ^ z` (Left round 3, Right round 3).
///
/// Lowers to `orn` + `eor` on ARM64, Cortex-M, and RISC-V `Zbb`, while `!y` executes ahead of
/// critical-path input `x` (`b`) on AMD64 and base RISC-V.
#[inline(always)]
const fn f3(x: u32, y: u32, z: u32) -> u32 {
    (x | !y) ^ z
}

/// Boolean function `f_4(x, y, z) = (x & z) | (y & !z)` (Left round 4, Right round 2).
///
/// Unlike `f_2`, `z` (`d`) is the MUX selector and both `y` and `z` are ready early, so `y & !z`
/// (`bic`/`andn`) executes off the critical path ahead of `x` (`b`).
#[inline(always)]
const fn f4(x: u32, y: u32, z: u32) -> u32 {
    (x & z) | (y & !z)
}

/// Boolean function `f_5(x, y, z) = x ^ (y | !z)` (Left round 5, Right round 1).
///
/// `y | !z` (`orn`) depends only on early inputs `(c, d)`, leaving a single `xor` on the
/// critical path once `x` (`b`) arrives.
#[inline(always)]
const fn f5(x: u32, y: u32, z: u32) -> u32 {
    x ^ (y | !z)
}

#[inline(always)]
const fn f_left(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => f1(x, y, z),
        1 => f2(x, y, z),
        2 => f3(x, y, z),
        3 => f4(x, y, z),
        _ => f5(x, y, z),
    }
}

#[inline(always)]
const fn f_right(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => f5(x, y, z),
        1 => f4(x, y, z),
        2 => f3(x, y, z),
        3 => f2(x, y, z),
        _ => f1(x, y, z),
    }
}

/// Single Left-line step `j` (`0..80`), returning updated `(a', c')` where
/// `a' = ROL_s(a + f(b, c, d) + X[r_j] + K) + e` and `c' = ROL_10(c)`.
#[inline(always)]
const fn step_left(j: usize, a: u32, b: u32, c: u32, d: u32, e: u32, x: &[u32; 16]) -> (u32, u32) {
    let round = j >> 4;
    let new_a = a
        .wrapping_add(x[(RL[j] & 15) as usize])
        .wrapping_add(KL[round])
        .wrapping_add(f_left(round, b, c, d))
        .rotate_left((SL[j] & 31) as u32)
        .wrapping_add(e);
    (new_a, c.rotate_left(10))
}

/// Single Right-line step `j` (`0..80`), returning updated `(a', c')` where
/// `a' = ROL_{s'}(a + f'(b, c, d) + X[r'_j] + K') + e` and `c' = ROL_10(c)`.
#[inline(always)]
const fn step_right(
    j: usize,
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    e: u32,
    x: &[u32; 16],
) -> (u32, u32) {
    let round = j >> 4;
    let new_a = a
        .wrapping_add(x[(RR[j] & 15) as usize])
        .wrapping_add(KR[round])
        .wrapping_add(f_right(round, b, c, d))
        .rotate_left((SR[j] & 31) as u32)
        .wrapping_add(e);
    (new_a, c.rotate_left(10))
}

/// Executes 5 consecutive steps (`j..j+5`) on both the Left and Right lines (one complete cycle
/// of the 5-word `(a, b, c, d, e)` state permutation).
///
/// Inlined on 64-bit targets (folding all schedule lookups and rotations into immediates) and
/// outlined on 32-bit targets (keeping Cortex-M and RV32 Flash and stack footprints compact).
#[cfg_attr(target_pointer_width = "32", inline(never))]
#[cfg_attr(not(target_pointer_width = "32"), inline(always))]
const fn dual_pentad(sl: &mut [u32; 5], sr: &mut [u32; 5], x: &[u32; 16], j: usize) {
    let [mut al, mut bl, mut cl, mut dl, mut el] = *sl;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *sr;

    (al, cl) = step_left(j, al, bl, cl, dl, el, x);
    (ar, cr) = step_right(j, ar, br, cr, dr, er, x);

    (el, bl) = step_left(j + 1, el, al, bl, cl, dl, x);
    (er, br) = step_right(j + 1, er, ar, br, cr, dr, x);

    (dl, al) = step_left(j + 2, dl, el, al, bl, cl, x);
    (dr, ar) = step_right(j + 2, dr, er, ar, br, cr, x);

    (cl, el) = step_left(j + 3, cl, dl, el, al, bl, x);
    (cr, er) = step_right(j + 3, cr, dr, er, ar, br, x);

    (bl, dl) = step_left(j + 4, bl, cl, dl, el, al, x);
    (br, dr) = step_right(j + 4, br, cr, dr, er, ar, x);

    *sl = [al, bl, cl, dl, el];
    *sr = [ar, br, cr, dr, er];
}

/// Decodes a 64-byte block into 16 little-endian 32-bit words (`X_0..X_15`).
#[inline(always)]
const fn decode_block(block: &[u8; 64]) -> [u32; 16] {
    let (c, _) = block.as_chunks::<4>();
    [
        u32::from_le_bytes(c[0]),
        u32::from_le_bytes(c[1]),
        u32::from_le_bytes(c[2]),
        u32::from_le_bytes(c[3]),
        u32::from_le_bytes(c[4]),
        u32::from_le_bytes(c[5]),
        u32::from_le_bytes(c[6]),
        u32::from_le_bytes(c[7]),
        u32::from_le_bytes(c[8]),
        u32::from_le_bytes(c[9]),
        u32::from_le_bytes(c[10]),
        u32::from_le_bytes(c[11]),
        u32::from_le_bytes(c[12]),
        u32::from_le_bytes(c[13]),
        u32::from_le_bytes(c[14]),
        u32::from_le_bytes(c[15]),
    ]
}

/// Compresses a single 64-byte message block into `state` per ISO/IEC 10118-3 / AB-9601.
///
/// Marked `#[inline(never)]` so multi-block callers do not over-unroll past L1 instruction-cache
/// budgets or hoist round constants across outer loop iterations.
#[inline(never)]
pub const fn compress_block(state: &mut [u32; 5], block: &[u8; 64]) {
    let prev = *state;
    let mut sl = prev;
    let mut sr = prev;
    let x = decode_block(block);

    dual_pentad(&mut sl, &mut sr, &x, 0);
    dual_pentad(&mut sl, &mut sr, &x, 5);
    dual_pentad(&mut sl, &mut sr, &x, 10);
    dual_pentad(&mut sl, &mut sr, &x, 15);
    dual_pentad(&mut sl, &mut sr, &x, 20);
    dual_pentad(&mut sl, &mut sr, &x, 25);
    dual_pentad(&mut sl, &mut sr, &x, 30);
    dual_pentad(&mut sl, &mut sr, &x, 35);
    dual_pentad(&mut sl, &mut sr, &x, 40);
    dual_pentad(&mut sl, &mut sr, &x, 45);
    dual_pentad(&mut sl, &mut sr, &x, 50);
    dual_pentad(&mut sl, &mut sr, &x, 55);
    dual_pentad(&mut sl, &mut sr, &x, 60);
    dual_pentad(&mut sl, &mut sr, &x, 65);
    dual_pentad(&mut sl, &mut sr, &x, 70);
    dual_pentad(&mut sl, &mut sr, &x, 75);

    let h0 = prev[1].wrapping_add(sl[2]).wrapping_add(sr[3]);
    let h1 = prev[2].wrapping_add(sl[3]).wrapping_add(sr[4]);
    let h2 = prev[3].wrapping_add(sl[4]).wrapping_add(sr[0]);
    let h3 = prev[4].wrapping_add(sl[0]).wrapping_add(sr[1]);
    let h4 = prev[0].wrapping_add(sl[1]).wrapping_add(sr[2]);
    *state = [h0, h1, h2, h3, h4];
}

/// Compresses a slice of 64-byte blocks sequentially into `state`.
#[inline]
pub const fn compress_blocks(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    let mut i = 0;
    while i < blocks.len() {
        compress_block(state, &blocks[i]);
        i += 1;
    }
}
