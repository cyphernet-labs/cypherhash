//! High-performance, human-auditable SHA-256 implementation in pure safe Rust.
//!
//! # Security & Audit Properties
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - `#![no_std]` by default with zero external dependencies.
//! - Constant-time, data-independent control flow and memory access patterns
//!   with respect to message contents (branches depend only on public input length).
//! - Direct correspondence to NIST FIPS PUB 180-4.
//!
//! # Examples
//! ```
//! use cypherhash::{Sha256, sha256};
//!
//! // One-shot (also usable in `const` contexts)
//! const DIGEST: [u8; 32] = sha256(b"abc");
//! assert_eq!(DIGEST[..4], [0xba, 0x78, 0x16, 0xbf]);
//!
//! // Streaming
//! let mut hasher = Sha256::new();
//! hasher.update(b"ab");
//! hasher.update(b"c");
//! assert_eq!(hasher.finalize(), DIGEST);
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

pub mod sha256;

pub use sha256::{BLOCK_SIZE, DIGEST_SIZE, Sha256, compress_block, compress_blocks, sha256};
