//! High-performance, human-auditable cryptographic hash functions in pure safe Rust.
//!
//! # Algorithms
//! - [`sha256`](mod@sha256): SHA-256 per NIST FIPS PUB 180-4.
//! - [`ripemd160`](mod@ripemd160): RIPEMD-160 per ISO/IEC 10118-3 and Dobbertin–Bosselaers–Preneel (AB-9601).
//! - [`hmac`](mod@hmac): HMAC (`HMAC-SHA-256` and `HMAC-RIPEMD-160`) per IETF RFC 2104 and NIST FIPS PUB 198-1.
//!
//! # Security & Audit Properties
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - `#![no_std]` by default with zero external dependencies.
//! - Constant-time, data-independent control flow and memory access patterns
//!   with respect to message contents (branches depend only on public input length),
//!   plus constant-time MAC tag verification ([`hmac::ct_eq`]).
//! - Direct correspondence to published specifications with nothing-up-my-sleeve constants.
//!
//! # Examples
//! ```
//! use cypherhash::{
//!     Hmac, HmacSha256, Ripemd160, Sha256, hmac_ripemd160, hmac_sha256, ripemd160, sha256,
//! };
//!
//! // One-shot (also usable in `const` contexts, e.g. Bitcoin HASH160 and compile-time MACs)
//! const SHA: [u8; 32] = sha256(b"abc");
//! const RMD: [u8; 20] = ripemd160(b"abc");
//! const HASH160: [u8; 20] = ripemd160(&SHA);
//! const MAC256: [u8; 32] = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
//! const MAC160: [u8; 20] = hmac_ripemd160(b"key", b"The quick brown fox jumps over the lazy dog");
//! assert_eq!(SHA[..4], [0xba, 0x78, 0x16, 0xbf]);
//! assert_eq!(RMD[..4], [0x8e, 0xb2, 0x08, 0xf7]);
//! assert_eq!(HASH160[..4], [0xbb, 0x1b, 0xe9, 0x8c]);
//! assert_eq!(MAC256[..4], [0xf7, 0xbc, 0x83, 0xf4]);
//! assert_eq!(MAC160[..4], [0x50, 0x27, 0x8a, 0x77]);
//!
//! // Streaming hash & HMAC
//! let mut hasher = Ripemd160::new();
//! hasher.update(b"ab");
//! hasher.update(b"c");
//! assert_eq!(hasher.finalize(), RMD);
//!
//! let mut sha = Sha256::new();
//! sha.update(b"abc");
//! assert_eq!(sha.finalize(), SHA);
//!
//! let mut mac = Hmac::<Sha256>::new(b"key");
//! mac.update(b"The quick brown fox ");
//! mac.update(b"jumps over the lazy dog");
//! assert!(mac.verify(&MAC256));
//! assert!(HmacSha256::new(b"key")
//!     .chain_update(b"The quick brown fox jumps over the lazy dog")
//!     .verify(&MAC256));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

pub mod hmac;
pub mod ripemd160;
pub mod sha256;

pub use hmac::{Hmac, HmacRipemd160, HmacSha256, hmac, hmac_ripemd160, hmac_sha256};
pub use ripemd160::{Ripemd160, ripemd160};
pub use sha256::{Sha256, sha256};
