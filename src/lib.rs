//! High-performance, human-auditable cryptographic hash functions in pure safe Rust.
//!
//! # Algorithms
//! - [`sha256`](mod@sha256): SHA-256 per NIST FIPS PUB 180-4.
//! - [`ripemd160`](mod@ripemd160): RIPEMD-160 per ISO/IEC 10118-3 and Dobbertin–Bosselaers–Preneel (AB-9601).
//! - [`hmac`](mod@hmac): HMAC (`HMAC-SHA-256` and `HMAC-RIPEMD-160`) per IETF RFC 2104 and NIST FIPS PUB 198-1.
//!
//! # Security & Audit Properties
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - `#![no_std]` and `no-alloc` by default with zero external dependencies.
//! - Constant-time, data-independent control flow and memory access patterns
//!   with respect to message contents (branches depend only on public input length),
//!   plus constant-time MAC tag verification ([`hmac::ct_eq`]).
//! - Direct correspondence to published specifications with nothing-up-my-sleeve constants.
//!
//! # Feature Flags
//! - `default` (`[]`): `no_std`, `no-alloc`, zero external dependencies.
//! - `std`: enables `std::io::Write` implementations on [`Sha256`], [`Ripemd160`], and [`Hmac<H>`]
//!   (and `amplify_io/std` when `amplify_io` is also enabled).
//! - `amplify_io`: enables `no_std`/`no-alloc`-compatible `amplify_io::traits::Write`
//!   implementations on [`Sha256`], [`Ripemd160`], and [`Hmac<H>`].
//! - `all`: enables both `std` and `amplify_io`.
//!
//! # Examples
//! ```
//! use cypherhash::{
//!     Digest, Hmac, HmacSha256, Ripemd160, Sha256, hash, hmac, hmac_ripemd160, hmac_sha256,
//!     ripemd160, sha256,
//! };
//!
//! // One-shot concrete functions (usable in `const` contexts, e.g. Bitcoin HASH160)
//! const SHA: [u8; 32] = sha256(b"abc");
//! const RMD: [u8; 20] = ripemd160(b"abc");
//! const HASH160: [u8; 20] = ripemd160(&SHA);
//! assert_eq!(SHA[..4], [0xba, 0x78, 0x16, 0xbf]);
//! assert_eq!(RMD[..4], [0x8e, 0xb2, 0x08, 0xf7]);
//! assert_eq!(HASH160[..4], [0xbb, 0x1b, 0xe9, 0x8c]);
//!
//! // Generic hashing via `Digest`
//! assert_eq!(hash::<Sha256>(b"abc"), SHA);
//! assert_eq!(hash::<Ripemd160>(b"abc"), RMD);
//!
//! // Generic one-shot & streaming HMAC over any `Digest`
//! let mac256 = hmac::<Sha256>(b"key", b"The quick brown fox jumps over the lazy dog");
//! let mac160 = hmac::<Ripemd160>(b"key", b"The quick brown fox jumps over the lazy dog");
//! assert_eq!(mac256[..4], [0xf7, 0xbc, 0x83, 0xf4]);
//! assert_eq!(mac160[..4], [0x50, 0x27, 0x8a, 0x77]);
//! assert_eq!(hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog"), mac256);
//! assert_eq!(hmac_ripemd160(b"key", b"The quick brown fox jumps over the lazy dog"), mac160);
//!
//! let mut mac = Hmac::<Sha256>::new(b"key");
//! mac.update(b"The quick brown fox ");
//! mac.update(b"jumps over the lazy dog");
//! assert!(mac.verify(&mac256));
//! assert!(HmacSha256::new(b"key")
//!     .chain_update(b"The quick brown fox jumps over the lazy dog")
//!     .verify(&mac256));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

pub mod hmac;
pub mod ripemd160;
pub mod sha256;

pub use hmac::{
    Hmac, HmacRipemd160, HmacSha256, hmac, hmac_ripemd160, hmac_sha256, verify_hmac,
    verify_hmac_slice, verify_hmac_truncated,
};
pub use ripemd160::{Ripemd160, ripemd160};
pub use sha256::{Sha256, sha256};

mod sealed {
    pub trait Sealed {}
    impl<const N: usize> Sealed for [u8; N] {}
}

/// Fixed-size stack byte array `[u8; N]` used for hash blocks and message digests.
///
/// This trait is sealed and automatically implemented for `[u8; N]` across all `const N: usize`,
/// guaranteeing in safe Rust that `as_ref().len() == as_mut().len() == Self::LEN` with zero
/// heap allocations or external dependencies.
pub trait ByteArray:
    sealed::Sealed + AsRef<[u8]> + AsMut<[u8]> + Copy + core::fmt::Debug + PartialEq + Eq
{
    /// Exact length of the byte array in bytes (`N` for `[u8; N]`).
    const LEN: usize;

    /// Returns an array of `Self::LEN` zero bytes (`[0u8; N]`).
    fn zeroed() -> Self;

    /// Returns an array of `Self::LEN` bytes initialized to `byte` (`[byte; N]`).
    fn splat(byte: u8) -> Self;
}

impl<const N: usize> ByteArray for [u8; N] {
    const LEN: usize = N;

    #[inline(always)]
    fn zeroed() -> Self {
        [0u8; N]
    }

    #[inline(always)]
    fn splat(byte: u8) -> Self {
        [byte; N]
    }
}

/// Cryptographic hash function interface shared by all hashes in `cypherhash`.
///
/// Implementing `Digest` provides a unified streaming, midstate-resumable, and one-shot hashing
/// interface and automatically enables generic constructions such as [`Hmac<H>`] and [`hmac()`].
pub trait Digest: Clone + Default + Sized {
    /// Canonical human-readable algorithm name (e.g. `"SHA-256"`, `"RIPEMD-160"`).
    const NAME: &'static str;

    /// Fixed-size output message digest byte array (e.g. `[u8; 32]`, `[u8; 20]`).
    type Output: ByteArray;

    /// Fixed-size input compression block byte array (e.g. `[u8; 64]`, `[u8; 128]`).
    type Block: ByteArray;

    /// Compact block-boundary chaining state (e.g. `[u32; 8]` for SHA-256, `[u32; 5]` for RIPEMD-160).
    type State: Copy + core::fmt::Debug + PartialEq + Eq;

    /// Input block size in bytes (`B` in RFC 2104; must equal `Self::Block::LEN`).
    const BLOCK_SIZE: usize = Self::Block::LEN;

    /// Output digest size in bytes (`L` in RFC 2104; must equal `Self::Output::LEN`).
    const DIGEST_SIZE: usize = Self::Output::LEN;

    /// Creates a new hasher initialized to the algorithm's standard initial value (`IV`).
    fn new() -> Self;

    /// Absorbs `data` into the streaming hash state.
    fn update(&mut self, data: &[u8]);

    /// Absorbs `data` and returns `self` for method chaining.
    #[inline]
    fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Completes final padding and returns the fixed-size message digest.
    fn finalize(self) -> Self::Output;

    /// Completes final padding, resets `self` back to its initial state, and returns the digest.
    #[inline]
    fn finalize_reset(&mut self) -> Self::Output {
        let digest = self.clone().finalize();
        self.reset();
        digest
    }

    /// Resets `self` back to its initial `IV` state.
    #[inline]
    fn reset(&mut self) {
        *self = Self::new();
    }

    /// Returns the total number of message bytes absorbed since initialization or the last reset.
    fn bytes_hashed(&self) -> u64;

    /// Returns the current chaining state (when `bytes_hashed() % Self::BLOCK_SIZE == 0`,
    /// this is the exact midstate of all absorbed blocks).
    fn midstate(&self) -> Self::State;

    /// Constructs a hasher from an existing block-aligned chaining `state` and the number of
    /// bytes already compressed (`bytes_compressed` must be a multiple of `Self::BLOCK_SIZE`).
    fn from_midstate(state: Self::State, bytes_compressed: u64) -> Self;

    /// Computes the digest of `data` in one shot.
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        Self::new().chain_update(data).finalize()
    }
}

/// Computes the cryptographic hash of `data` in one shot using algorithm `D`.
#[inline]
pub fn hash<D: Digest>(data: &[u8]) -> D::Output {
    D::digest(data)
}
