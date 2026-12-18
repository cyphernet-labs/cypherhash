//! Keyed-Hash Message Authentication Code (HMAC) per IETF RFC 2104 and NIST FIPS PUB 198-1.
//!
//! # Construction (`HMAC(K, m)`)
//! Given an underlying Merkle-Damgård hash `H` with `B = 64`-byte blocks and `L`-byte digests:
//! 1. Normalize the secret key `K` to a 64-byte block `K_0`:
//!    - If `K.len() <= 64`, right-pad `K` with zero bytes (`K || 0^{64 - K.len()}`).
//!    - If `K.len() > 64`, hash `K` first and right-pad with zero bytes (`H(K) || 0^{64 - L}`).
//! 2. Form inner and outer padded key blocks:
//!    - `K_ipad = K_0 ^ [0x36; 64]`
//!    - `K_opad = K_0 ^ [0x5c; 64]`
//! 3. Evaluate `H(K_opad || H(K_ipad || m))`.
//!
//! # Microarchitectural & Security Design (AMD64, ARM64, Cortex-M, RISC-V)
//! - **Precomputed `(ipad, opad)` midstates**: Both `K_ipad` and `K_opad` are exact 64-byte blocks.
//!   Compressing them once during initialization stores only the compact chaining states
//!   (`2 * 32 = 64` bytes for SHA-256, `2 * 20 = 40` bytes for RIPEMD-160). Subsequent
//!   `reset()` / `finalize_reset()` calls reuse those midstates directly with **zero** key-pad
//!   block compressions—halving the block compression count on short messages in HKDF, PBKDF2,
//!   and session-authenticated protocols.
//! - **Single-buffer in-place pad schedule**: Key normalization XORs `K` into `[0x36; 64]`,
//!   compresses `ipad_state`, and flips `K_0 ^ 0x36` into `K_0 ^ 0x5c` in place via
//!   `^= (0x36 ^ 0x5c)`—keeping only one 64-byte buffer live across `compress_block` calls on
//!   stack-constrained Cortex-M and RV32 targets, and retaining **zero** raw key bytes in the
//!   authenticator struct.
//! - **Direct single-block outer finalization**: Because `L < 56` for both SHA-256 (`32`) and
//!   RIPEMD-160 (`20`), the outer hash payload following `opad_state` always fits into one final
//!   64-byte padded block without instantiating a second streaming hasher buffer.
//! - **Constant-time tag verification**: [`ct_eq`] and all `verify*` methods accumulate bitwise
//!   differences through [`core::hint::black_box`] barriers inside a `#[inline(never)]` loop so
//!   optimizers cannot lower MAC tag comparison to an early-exiting `memcmp`/`bcmp`.

mod ripemd160;
mod sha256;

pub use self::ripemd160::{
    HmacRipemd160, RIPEMD160_DIGEST_SIZE, RIPEMD160_MAX_INPUT_LEN, hmac_ripemd160,
    verify_hmac_ripemd160, verify_hmac_ripemd160_truncated,
};
pub use self::sha256::{
    HmacSha256, SHA256_DIGEST_SIZE, SHA256_MAX_INPUT_LEN, hmac_sha256, verify_hmac_sha256,
    verify_hmac_sha256_truncated,
};

/// HMAC key block size in bytes (`B = 64` bytes / 512 bits for SHA-256 and RIPEMD-160).
pub const BLOCK_SIZE: usize = 64;

/// RFC 2104 / FIPS 198-1 inner padding byte (`0x36`).
pub const IPAD: u8 = 0x36;

/// RFC 2104 / FIPS 198-1 outer padding byte (`0x5c`).
pub const OPAD: u8 = 0x5c;

/// Compares two byte slices in constant time with respect to their contents.
///
/// Returns `false` immediately if `lhs.len() != rhs.len()` (lengths are public metadata);
/// when lengths match, every byte pair is XOR-accumulated through [`core::hint::black_box`]
/// barriers without data-dependent branches or memory accesses.
#[inline(never)]
pub const fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < lhs.len() {
        diff |= core::hint::black_box(lhs[i] ^ rhs[i]);
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

/// Verifies a non-empty leftmost-truncated MAC tag (`1 <= expected_prefix.len() <= tag.len()`)
/// in constant time per RFC 2104 Section 5 and FIPS PUB 198-1 Section 5.
///
/// Empty prefixes (`expected_prefix.is_empty()`) and overlong prefixes
/// (`expected_prefix.len() > tag.len()`) are unconditionally rejected (`false`).
#[inline]
pub(crate) const fn ct_verify_truncated(tag: &[u8], expected_prefix: &[u8]) -> bool {
    if expected_prefix.is_empty() || expected_prefix.len() > tag.len() {
        return false;
    }
    let (prefix, _) = tag.split_at(expected_prefix.len());
    ct_eq(prefix, expected_prefix)
}

/// Initializes `pad` as `K_0 ^ [IPAD; 64]` given a normalized key slice (`norm_key.len() <= 64`).
#[inline(always)]
pub(crate) const fn make_ipad_block(norm_key: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut pad = [IPAD; BLOCK_SIZE];
    let mut i = 0;
    while i < norm_key.len() {
        pad[i] ^= norm_key[i];
        i += 1;
    }
    pad
}

/// Transforms `K_0 ^ IPAD` into `K_0 ^ OPAD` in place using `(k ^ IPAD) ^ (IPAD ^ OPAD) = k ^ OPAD`.
#[inline(always)]
pub(crate) const fn flip_ipad_to_opad(pad: &mut [u8; BLOCK_SIZE]) {
    const DELTA: u8 = IPAD ^ OPAD;
    let mut i = 0;
    while i < BLOCK_SIZE {
        pad[i] ^= DELTA;
        i += 1;
    }
}

/// Hash algorithm supported by the generic [`Hmac<H>`] authenticator and [`hmac`] function.
pub trait HmacHash: Sized {
    /// Concrete underlying HMAC state machine (`HmacSha256`, `HmacRipemd160`).
    type Engine: Clone + core::fmt::Debug;

    /// Fixed-size output authentication tag (`[u8; 32]`, `[u8; 20]`).
    type Tag: AsRef<[u8]> + AsMut<[u8]> + Copy + core::fmt::Debug + PartialEq + Eq;

    /// Precomputed chaining midstate array (`[u32; 8]`, `[u32; 5]`).
    type State: Copy + core::fmt::Debug + PartialEq + Eq;

    /// Hash input block size in bytes (`B` in RFC 2104).
    const BLOCK_SIZE: usize;

    /// Hash output digest / MAC tag size in bytes (`L` in RFC 2104).
    const DIGEST_SIZE: usize;

    /// Initializes the concrete HMAC engine from `key`.
    fn new_engine(key: &[u8]) -> Self::Engine;

    /// Constructs the concrete HMAC engine from precomputed `(ipad_state, opad_state)` midstates.
    fn engine_from_key_states(ipad_state: Self::State, opad_state: Self::State) -> Self::Engine;

    /// Returns the precomputed `(ipad_state, opad_state)` midstates.
    fn engine_key_states(engine: &Self::Engine) -> (Self::State, Self::State);

    /// Returns the number of message bytes absorbed since initialization or reset.
    fn engine_bytes_hashed(engine: &Self::Engine) -> u64;

    /// Resets the engine to its initial keyed state without recomputing key pads.
    fn engine_reset(engine: &mut Self::Engine);

    /// Absorbs `data` into the inner hash stream.
    fn engine_update(engine: &mut Self::Engine, data: &[u8]);

    /// Completes the inner and outer hashes and returns the authentication tag.
    fn engine_finalize(engine: Self::Engine) -> Self::Tag;

    /// Completes the MAC, resets the engine back to its keyed initial state, and returns the tag.
    fn engine_finalize_reset(engine: &mut Self::Engine) -> Self::Tag;

    /// Computes the HMAC authentication tag of `data` under `key` in one shot.
    fn one_shot(key: &[u8], data: &[u8]) -> Self::Tag;
}

/// Generic streaming HMAC authenticator parameterized by hash algorithm `H`
/// (e.g. `Hmac<Sha256>` or `Hmac<Ripemd160>`).
///
/// For `const fn` evaluation in compile-time contexts, use the concrete engines [`HmacSha256`] /
/// [`HmacRipemd160`] or one-shot functions [`hmac_sha256`] / [`hmac_ripemd160`] directly.
#[derive(Clone)]
pub struct Hmac<H: HmacHash>(H::Engine);

impl<H: HmacHash> core::fmt::Debug for Hmac<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl<H: HmacHash> Hmac<H> {
    /// Creates a new keyed `Hmac<H>` instance per RFC 2104 / FIPS PUB 198-1.
    #[inline]
    pub fn new(key: &[u8]) -> Self {
        Self(H::new_engine(key))
    }

    /// Creates an `Hmac<H>` instance directly from precomputed `(ipad_state, opad_state)` midstates.
    #[inline]
    pub fn from_key_states(ipad_state: H::State, opad_state: H::State) -> Self {
        Self(H::engine_from_key_states(ipad_state, opad_state))
    }

    /// Returns the precomputed `(ipad_state, opad_state)` midstates for this key.
    #[inline]
    pub fn key_states(&self) -> (H::State, H::State) {
        H::engine_key_states(&self.0)
    }

    /// Returns the total number of message bytes absorbed since initialization or reset.
    #[inline]
    pub fn bytes_hashed(&self) -> u64 {
        H::engine_bytes_hashed(&self.0)
    }

    /// Resets the authenticator back to its keyed initial state without recomputing key pads.
    #[inline]
    pub fn reset(&mut self) {
        H::engine_reset(&mut self.0);
    }

    /// Absorbs `data` into the inner hash stream.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        H::engine_update(&mut self.0, data);
    }

    /// Absorbs `data` and returns `self` for method chaining.
    #[inline]
    pub fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Completes the HMAC computation and returns the fixed-size authentication tag.
    #[inline]
    pub fn finalize(self) -> H::Tag {
        H::engine_finalize(self.0)
    }

    /// Completes the HMAC computation, resets `self` to the keyed initial state, and returns the tag.
    #[inline]
    pub fn finalize_reset(&mut self) -> H::Tag {
        H::engine_finalize_reset(&mut self.0)
    }

    /// Finalizes `self` and verifies the full authentication tag in constant time.
    #[inline]
    pub fn verify(self, expected: &H::Tag) -> bool {
        let tag = self.finalize();
        ct_eq(tag.as_ref(), expected.as_ref())
    }

    /// Finalizes and resets `self`, verifying the full authentication tag in constant time.
    #[inline]
    pub fn verify_reset(&mut self, expected: &H::Tag) -> bool {
        let tag = self.finalize_reset();
        ct_eq(tag.as_ref(), expected.as_ref())
    }

    /// Finalizes `self` and verifies a full-length slice tag (`expected.len() == H::DIGEST_SIZE`)
    /// in constant time.
    #[inline]
    pub fn verify_slice(self, expected: &[u8]) -> bool {
        let tag = self.finalize();
        ct_eq(tag.as_ref(), expected)
    }

    /// Finalizes `self` and verifies a non-empty leftmost-truncated tag
    /// (`1 <= expected_prefix.len() <= H::DIGEST_SIZE`) in constant time per RFC 2104 Section 5.
    #[inline]
    pub fn verify_truncated(self, expected_prefix: &[u8]) -> bool {
        let tag = self.finalize();
        ct_verify_truncated(tag.as_ref(), expected_prefix)
    }

    /// Unwraps the underlying concrete HMAC engine (`HmacSha256` or `HmacRipemd160`).
    #[inline]
    pub fn into_inner(self) -> H::Engine {
        self.0
    }
}

#[cfg(feature = "std")]
impl<H: HmacHash> std::io::Write for Hmac<H> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Computes the HMAC authentication tag of `data` under `key` in one shot for hash `H`
/// (e.g. `hmac::<Sha256>(key, data)` or `hmac::<Ripemd160>(key, data)`).
#[inline]
pub fn hmac<H: HmacHash>(key: &[u8], data: &[u8]) -> H::Tag {
    H::one_shot(key, data)
}
