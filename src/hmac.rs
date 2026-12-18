//! Generic Keyed-Hash Message Authentication Code (HMAC) per IETF RFC 2104 and NIST FIPS PUB 198-1.
//!
//! # Construction (`HMAC(K, m)`)
//! Given any cryptographic hash `H` implementing [`Digest`] with `B`-byte blocks
//! (`H::BLOCK_SIZE`) and `L`-byte digests (`H::DIGEST_SIZE`, `L <= B`):
//! 1. Normalize the secret key `K` to a `B`-byte block `K_0`:
//!    - If `K.len() <= B`, right-pad `K` with zero bytes (`K || 0^{B - K.len()}`).
//!    - If `K.len() > B`, hash `K` first and right-pad with zero bytes (`H(K) || 0^{B - L}`).
//! 2. Form inner and outer padded key blocks:
//!    - `K_ipad = K_0 ^ [0x36; B]`
//!    - `K_opad = K_0 ^ [0x5c; B]`
//! 3. Evaluate `H(K_opad || H(K_ipad || m))`.
//!
//! # Microarchitectural & Security Design (AMD64, ARM64, Cortex-M, RISC-V)
//! - **Single generic implementation**: Written once over [`Digest`] with zero
//!   per-hash code duplication, zero heap allocations, and compile-time verification that
//!   `0 < H::DIGEST_SIZE <= H::BLOCK_SIZE`.
//! - **Precomputed `(ipad, opad)` midstates**: Both `K_ipad` and `K_opad` are exact `B`-byte
//!   blocks. Compressing them once during initialization stores only the compact chaining states
//!   `H::State` (`2 * 32 = 64` bytes for SHA-256, `2 * 20 = 40` bytes for RIPEMD-160). Subsequent
//!   `reset()` and `finalize_reset()` calls restore `ipad_state` in `O(1)` with **zero** key-pad
//!   block compressions—halving block compressions on short messages in HKDF, PBKDF2, and
//!   session-authenticated protocols.
//! - **Single-buffer in-place pad schedule**: Key normalization XORs the key into `[0x36; B]`,
//!   absorbs `K_ipad`, and flips `K_0 ^ 0x36` into `K_0 ^ 0x5c` in place via `^= (0x36 ^ 0x5c)`—
//!   keeping only one `H::Block` stack buffer live across block compressions on stack-constrained
//!   Cortex-M and RV32 targets, and retaining **zero** raw key bytes in [`Hmac<H>`].
//! - **Constant-time tag verification**: [`ct_eq`] and all `verify*` methods accumulate bitwise
//!   differences through [`core::hint::black_box`] barriers inside a `#[inline(never)]` loop so
//!   optimizers cannot lower MAC tag comparison to an early-exiting `memcmp`/`bcmp`.

use crate::{ByteArray, Digest, Ripemd160, Sha256};

/// RFC 2104 / FIPS 198-1 inner padding byte (`0x36`).
pub const IPAD: u8 = 0x36;

/// RFC 2104 / FIPS 198-1 outer padding byte (`0x5c`).
pub const OPAD: u8 = 0x5c;

/// Type alias for [`Hmac`] instantiated with [`Sha256`] (`HMAC-SHA-256`, RFC 4231).
pub type HmacSha256 = Hmac<Sha256>;

/// Type alias for [`Hmac`] instantiated with [`Ripemd160`] (`HMAC-RIPEMD-160`, RFC 2286).
pub type HmacRipemd160 = Hmac<Ripemd160>;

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
const fn ct_verify_truncated(tag: &[u8], expected_prefix: &[u8]) -> bool {
    if expected_prefix.is_empty() || expected_prefix.len() > tag.len() {
        return false;
    }
    let (prefix, _) = tag.split_at(expected_prefix.len());
    ct_eq(prefix, expected_prefix)
}

/// Generic streaming HMAC authenticator parameterized over any [`Digest`] `H`
/// (e.g. `Hmac<Sha256>`, `Hmac<Ripemd160>`).
///
/// Footprint is `size_of::<H>() + 2 * size_of::<H::State>()` bytes (`168` bytes for `Sha256`,
/// `<= 136` bytes for `Ripemd160`) with zero heap allocations and zero raw key bytes retained.
#[derive(Clone)]
pub struct Hmac<H: Digest> {
    inner: H,
    ipad_state: H::State,
    opad_state: H::State,
}

impl<H: Digest> core::fmt::Debug for Hmac<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hmac")
            .field("algorithm", &H::NAME)
            .field("bytes_hashed", &self.bytes_hashed())
            .finish_non_exhaustive()
    }
}

impl<H: Digest> Hmac<H> {
    /// Input key block size in bytes (`B` in RFC 2104).
    pub const BLOCK_SIZE: usize = H::BLOCK_SIZE;

    /// Output authentication tag size in bytes (`L` in RFC 2104).
    pub const DIGEST_SIZE: usize = H::DIGEST_SIZE;

    const INVARIANTS: () = {
        assert!(
            H::BLOCK_SIZE == H::Block::LEN,
            "Digest::BLOCK_SIZE must equal Digest::Block::LEN"
        );
        assert!(
            H::DIGEST_SIZE == H::Output::LEN,
            "Digest::DIGEST_SIZE must equal Digest::Output::LEN"
        );
        assert!(H::BLOCK_SIZE > 0, "Digest::BLOCK_SIZE must be non-zero");
        assert!(H::DIGEST_SIZE > 0, "Digest::DIGEST_SIZE must be non-zero");
        assert!(
            H::DIGEST_SIZE <= H::BLOCK_SIZE,
            "RFC 2104 requires Digest::DIGEST_SIZE <= Digest::BLOCK_SIZE"
        );
    };

    /// Creates a new keyed `Hmac<H>` authenticator per RFC 2104 / FIPS PUB 198-1.
    ///
    /// Keys longer than `H::BLOCK_SIZE` bytes are first hashed with `H::digest(key)` per RFC 2104 §2.
    #[inline]
    pub fn new(key: &[u8]) -> Self {
        let () = Self::INVARIANTS;
        let (ipad_state, opad_state) = derive_key_states::<H>(key);
        Self::from_key_states(ipad_state, opad_state)
    }

    /// Constructs an `Hmac<H>` authenticator directly from precomputed `(ipad_state, opad_state)`
    /// midstates without running key-pad block compressions.
    #[inline]
    pub fn from_key_states(ipad_state: H::State, opad_state: H::State) -> Self {
        let () = Self::INVARIANTS;
        Self {
            inner: H::from_midstate(ipad_state, H::BLOCK_SIZE as u64),
            ipad_state,
            opad_state,
        }
    }

    /// Returns the precomputed `(ipad_state, opad_state)` midstates for this key.
    #[inline]
    pub fn key_states(&self) -> (H::State, H::State) {
        (self.ipad_state, self.opad_state)
    }

    /// Returns the total number of message bytes absorbed since initialization or the last `reset()`.
    #[inline]
    pub fn bytes_hashed(&self) -> u64 {
        self.inner.bytes_hashed() - (H::BLOCK_SIZE as u64)
    }

    /// Resets the authenticator back to its keyed initial state in `O(1)` without recomputing
    /// the `ipad` or `opad` compressions.
    #[inline]
    pub fn reset(&mut self) {
        self.inner = H::from_midstate(self.ipad_state, H::BLOCK_SIZE as u64);
    }

    /// Absorbs `data` into the inner hash stream.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Absorbs `data` and returns `self` for method chaining.
    #[inline]
    pub fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Completes the inner and outer hashes and returns the fixed-size authentication tag.
    #[inline]
    pub fn finalize(self) -> H::Output {
        let inner_digest = self.inner.finalize();
        finalize_outer::<H>(self.opad_state, &inner_digest)
    }

    /// Completes the MAC computation, resets `self` back to its keyed initial state without
    /// recomputing key pads, and returns the fixed-size authentication tag.
    #[inline]
    pub fn finalize_reset(&mut self) -> H::Output {
        let inner_digest = self.inner.finalize_reset();
        self.inner = H::from_midstate(self.ipad_state, H::BLOCK_SIZE as u64);
        finalize_outer::<H>(self.opad_state, &inner_digest)
    }

    /// Finalizes `self` and verifies the full authentication tag in constant time.
    #[inline]
    pub fn verify(self, expected: &H::Output) -> bool {
        let tag = self.finalize();
        ct_eq(tag.as_ref(), expected.as_ref())
    }

    /// Finalizes and resets `self`, verifying the full authentication tag in constant time.
    #[inline]
    pub fn verify_reset(&mut self, expected: &H::Output) -> bool {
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
}

#[cfg(feature = "std")]
impl<H: Digest> std::io::Write for Hmac<H> {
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

#[cfg(feature = "amplify_io")]
impl<H: Digest> amplify_io::traits::Write for Hmac<H> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> amplify_io::IoResult<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> amplify_io::IoResult<()> {
        Ok(())
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> amplify_io::IoResult<()> {
        self.update(buf);
        Ok(())
    }
}

/// Computes `HMAC-H(key, data)` in one shot for any [`Digest`] `H`
/// (e.g. `hmac::<Sha256>(key, data)` or `hmac::<Ripemd160>(key, data)`).
#[inline]
pub fn hmac<H: Digest>(key: &[u8], data: &[u8]) -> H::Output {
    Hmac::<H>::new(key).chain_update(data).finalize()
}

/// Computes `HMAC-H(key, data)` and verifies `expected` in constant time.
#[inline]
pub fn verify_hmac<H: Digest>(key: &[u8], data: &[u8], expected: &H::Output) -> bool {
    Hmac::<H>::new(key).chain_update(data).verify(expected)
}

/// Computes `HMAC-H(key, data)` and verifies a full-length slice tag
/// (`expected.len() == H::DIGEST_SIZE`) in constant time.
#[inline]
pub fn verify_hmac_slice<H: Digest>(key: &[u8], data: &[u8], expected: &[u8]) -> bool {
    Hmac::<H>::new(key).chain_update(data).verify_slice(expected)
}

/// Computes `HMAC-H(key, data)` and verifies a non-empty leftmost-truncated tag
/// (`1 <= expected_prefix.len() <= H::DIGEST_SIZE`) in constant time per RFC 2104 Section 5.
#[inline]
pub fn verify_hmac_truncated<H: Digest>(key: &[u8], data: &[u8], expected_prefix: &[u8]) -> bool {
    Hmac::<H>::new(key)
        .chain_update(data)
        .verify_truncated(expected_prefix)
}

/// Convenience alias for `hmac::<Sha256>(key, data)`.
#[inline]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; Sha256::DIGEST_SIZE] {
    hmac::<Sha256>(key, data)
}

/// Convenience alias for `hmac::<Ripemd160>(key, data)`.
#[inline]
pub fn hmac_ripemd160(key: &[u8], data: &[u8]) -> [u8; Ripemd160::DIGEST_SIZE] {
    hmac::<Ripemd160>(key, data)
}

/// Convenience alias for `verify_hmac::<Sha256>(key, data, expected)`.
#[inline]
pub fn verify_hmac_sha256(
    key: &[u8],
    data: &[u8],
    expected: &[u8; Sha256::DIGEST_SIZE],
) -> bool {
    verify_hmac::<Sha256>(key, data, expected)
}

/// Convenience alias for `verify_hmac_truncated::<Sha256>(key, data, expected_prefix)`.
#[inline]
pub fn verify_hmac_sha256_truncated(key: &[u8], data: &[u8], expected_prefix: &[u8]) -> bool {
    verify_hmac_truncated::<Sha256>(key, data, expected_prefix)
}

/// Convenience alias for `verify_hmac::<Ripemd160>(key, data, expected)`.
#[inline]
pub fn verify_hmac_ripemd160(
    key: &[u8],
    data: &[u8],
    expected: &[u8; Ripemd160::DIGEST_SIZE],
) -> bool {
    verify_hmac::<Ripemd160>(key, data, expected)
}

/// Convenience alias for `verify_hmac_truncated::<Ripemd160>(key, data, expected_prefix)`.
#[inline]
pub fn verify_hmac_ripemd160_truncated(key: &[u8], data: &[u8], expected_prefix: &[u8]) -> bool {
    verify_hmac_truncated::<Ripemd160>(key, data, expected_prefix)
}

/// Derives `(ipad_state, opad_state)` from `key` using a single `H::Block` stack buffer.
#[inline]
fn derive_key_states<H: Digest>(key: &[u8]) -> (H::State, H::State) {
    let mut pad = H::Block::splat(IPAD);
    if key.len() <= H::BLOCK_SIZE {
        xor_key_into_pad(pad.as_mut(), key);
    } else {
        let hashed_key = H::digest(key);
        xor_key_into_pad(pad.as_mut(), hashed_key.as_ref());
    }

    let mut hasher = H::new();
    hasher.update(pad.as_ref());
    let ipad_state = hasher.midstate();

    flip_ipad_to_opad(pad.as_mut());
    hasher.reset();
    hasher.update(pad.as_ref());
    let opad_state = hasher.midstate();

    (ipad_state, opad_state)
}

/// Completes the outer hash `H((K_0 ^ opad) || inner_digest)` from the precomputed `opad_state`.
#[inline]
fn finalize_outer<H: Digest>(opad_state: H::State, inner_digest: &H::Output) -> H::Output {
    let mut outer = H::from_midstate(opad_state, H::BLOCK_SIZE as u64);
    outer.update(inner_digest.as_ref());
    outer.finalize()
}

/// XORs normalized `norm_key` (`norm_key.len() <= pad.len()`) into `pad` initialized with `IPAD`.
#[inline(always)]
fn xor_key_into_pad(pad: &mut [u8], norm_key: &[u8]) {
    let (prefix, _) = pad.split_at_mut(norm_key.len());
    let mut i = 0;
    while i < prefix.len() {
        prefix[i] ^= norm_key[i];
        i += 1;
    }
}

/// Transforms `K_0 ^ IPAD` into `K_0 ^ OPAD` in place using `(k ^ IPAD) ^ (IPAD ^ OPAD) = k ^ OPAD`.
#[inline(always)]
fn flip_ipad_to_opad(pad: &mut [u8]) {
    const DELTA: u8 = IPAD ^ OPAD;
    let mut i = 0;
    while i < pad.len() {
        pad[i] ^= DELTA;
        i += 1;
    }
}
