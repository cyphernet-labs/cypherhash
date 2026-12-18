//! High-performance, human-auditable cryptographic hash functions in pure safe Rust.
//!
//! # Algorithms
//! - [`sha256`](mod@sha256): SHA-256 per NIST FIPS PUB 180-4.
//! - [`ripemd160`](mod@ripemd160): RIPEMD-160 per ISO/IEC 10118-3 and Dobbertin–Bosselaers–Preneel (AB-9601).
//!
//! # Security & Audit Properties
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - `#![no_std]` by default with zero external dependencies.
//! - Constant-time, data-independent control flow and memory access patterns
//!   with respect to message contents (branches depend only on public input length).
//! - Direct correspondence to published specifications with nothing-up-my-sleeve constants.
//!
//! # Examples
//! ```
//! use cypherhash::{Ripemd160, Sha256, ripemd160, sha256};
//!
//! // One-shot (also usable in `const` contexts, e.g. Bitcoin HASH160)
//! const SHA: [u8; 32] = sha256(b"abc");
//! const RMD: [u8; 20] = ripemd160(b"abc");
//! const HASH160: [u8; 20] = ripemd160(&SHA);
//! assert_eq!(SHA[..4], [0xba, 0x78, 0x16, 0xbf]);
//! assert_eq!(RMD[..4], [0x8e, 0xb2, 0x08, 0xf7]);
//! assert_eq!(HASH160[..4], [0xbb, 0x1b, 0xe9, 0x8c]);
//!
//! // Streaming
//! let mut hasher = Ripemd160::new();
//! hasher.update(b"ab");
//! hasher.update(b"c");
//! assert_eq!(hasher.finalize(), RMD);
//!
//! let mut sha = Sha256::new();
//! sha.update(b"abc");
//! assert_eq!(sha.finalize(), SHA);
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

pub mod ripemd160;
pub mod sha256;

pub use ripemd160::{Ripemd160, ripemd160};
pub use sha256::{Sha256, sha256};
