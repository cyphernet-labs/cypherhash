//! Concrete `const`-evaluatable `HMAC-SHA-256` engine and one-shot primitives.

use super::{BLOCK_SIZE, HmacHash, ct_eq, ct_verify_truncated, flip_ipad_to_opad, make_ipad_block};
use crate::sha256::{
    self, DIGEST_SIZE, IV, MAX_INPUT_LEN, Sha256, compress_block, compress_blocks, sha256,
};

/// `HMAC-SHA-256` authentication tag size in bytes (256 bits).
pub const SHA256_DIGEST_SIZE: usize = DIGEST_SIZE;

/// Maximum message length in bytes permitted by `HMAC-SHA-256` (`(2^61 - 1) - 64` bytes,
/// accounting for the 64-byte `K_0 ^ ipad` prefix block hashed inside SHA-256).
pub const SHA256_MAX_INPUT_LEN: u64 = MAX_INPUT_LEN - (BLOCK_SIZE as u64);

/// Streaming `HMAC-SHA-256` authenticator state (RFC 2104 / RFC 4231 / FIPS PUB 198-1).
///
/// Footprint is 168 bytes (`104`-byte inner `Sha256` + `32`-byte `ipad_state` + `32`-byte
/// `opad_state`) with zero heap allocations and zero raw key bytes retained in memory.
#[derive(Clone)]
pub struct HmacSha256 {
    inner: Sha256,
    ipad_state: [u32; 8],
    opad_state: [u32; 8],
}

impl core::fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacSha256")
            .field("bytes_hashed", &self.bytes_hashed())
            .finish_non_exhaustive()
    }
}

impl HmacSha256 {
    /// Creates a new `HmacSha256` authenticator initialized with `key` (`const`-compatible).
    ///
    /// Keys longer than 64 bytes are first hashed with SHA-256 per RFC 2104 Section 2.
    #[inline]
    pub const fn new(key: &[u8]) -> Self {
        let (ipad_state, opad_state) = derive_key_states(key);
        Self::from_key_states(ipad_state, opad_state)
    }

    /// Constructs an `HmacSha256` authenticator directly from precomputed `(ipad_state, opad_state)`
    /// SHA-256 midstates without running any key-schedule block compressions.
    #[inline]
    pub const fn from_key_states(ipad_state: [u32; 8], opad_state: [u32; 8]) -> Self {
        Self {
            inner: Sha256::from_midstate(ipad_state, BLOCK_SIZE as u64),
            ipad_state,
            opad_state,
        }
    }

    /// Returns the precomputed `(ipad_state, opad_state)` SHA-256 midstates for this key.
    #[inline]
    pub const fn key_states(&self) -> ([u32; 8], [u32; 8]) {
        (self.ipad_state, self.opad_state)
    }

    /// Returns the number of message bytes absorbed since initialization or the last `reset()`.
    #[inline]
    pub const fn bytes_hashed(&self) -> u64 {
        self.inner.bytes_hashed() - (BLOCK_SIZE as u64)
    }

    /// Resets the authenticator back to its keyed initial state in `O(1)` without recomputing
    /// the `ipad` or `opad` compressions.
    #[inline]
    pub const fn reset(&mut self) {
        self.inner = Sha256::from_midstate(self.ipad_state, BLOCK_SIZE as u64);
    }

    /// Absorbs `data` into the inner `SHA-256` stream (`const`-compatible).
    ///
    /// Full 64-byte blocks are compressed directly from `data` without intermediate buffer copies.
    #[inline]
    pub const fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Absorbs `data` and returns `self` for method chaining (`const`-compatible).
    #[inline]
    pub const fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Completes the inner and outer `SHA-256` hashes and returns the 32-byte MAC tag.
    #[inline]
    pub const fn finalize(self) -> [u8; DIGEST_SIZE] {
        let inner_digest = self.inner.finalize();
        finalize_outer(self.opad_state, &inner_digest)
    }

    /// Completes the MAC computation, resets `self` back to its keyed initial state without
    /// recomputing key pads, and returns the 32-byte MAC tag.
    #[inline]
    pub const fn finalize_reset(&mut self) -> [u8; DIGEST_SIZE] {
        let inner_digest = self.inner.finalize_reset();
        self.inner = Sha256::from_midstate(self.ipad_state, BLOCK_SIZE as u64);
        finalize_outer(self.opad_state, &inner_digest)
    }

    /// Finalizes `self` and verifies `expected` in constant time.
    #[inline]
    pub const fn verify(self, expected: &[u8; DIGEST_SIZE]) -> bool {
        let tag = self.finalize();
        ct_eq(&tag, expected)
    }

    /// Finalizes and resets `self`, verifying `expected` in constant time.
    #[inline]
    pub const fn verify_reset(&mut self, expected: &[u8; DIGEST_SIZE]) -> bool {
        let tag = self.finalize_reset();
        ct_eq(&tag, expected)
    }

    /// Finalizes `self` and verifies a runtime slice (`expected.len() == 32`) in constant time.
    #[inline]
    pub const fn verify_slice(self, expected: &[u8]) -> bool {
        let tag = self.finalize();
        ct_eq(&tag, expected)
    }

    /// Finalizes `self` and verifies a non-empty leftmost-truncated tag (`1..=32` bytes)
    /// in constant time per RFC 2104 Section 5.
    #[inline]
    pub const fn verify_truncated(self, expected_prefix: &[u8]) -> bool {
        let tag = self.finalize();
        ct_verify_truncated(&tag, expected_prefix)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for HmacSha256 {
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

impl HmacHash for Sha256 {
    type Engine = HmacSha256;
    type Tag = [u8; DIGEST_SIZE];
    type State = [u32; 8];

    const BLOCK_SIZE: usize = sha256::BLOCK_SIZE;
    const DIGEST_SIZE: usize = DIGEST_SIZE;

    #[inline]
    fn new_engine(key: &[u8]) -> Self::Engine {
        HmacSha256::new(key)
    }

    #[inline]
    fn engine_from_key_states(ipad_state: Self::State, opad_state: Self::State) -> Self::Engine {
        HmacSha256::from_key_states(ipad_state, opad_state)
    }

    #[inline]
    fn engine_key_states(engine: &Self::Engine) -> (Self::State, Self::State) {
        engine.key_states()
    }

    #[inline]
    fn engine_bytes_hashed(engine: &Self::Engine) -> u64 {
        engine.bytes_hashed()
    }

    #[inline]
    fn engine_reset(engine: &mut Self::Engine) {
        engine.reset();
    }

    #[inline]
    fn engine_update(engine: &mut Self::Engine, data: &[u8]) {
        engine.update(data);
    }

    #[inline]
    fn engine_finalize(engine: Self::Engine) -> Self::Tag {
        engine.finalize()
    }

    #[inline]
    fn engine_finalize_reset(engine: &mut Self::Engine) -> Self::Tag {
        engine.finalize_reset()
    }

    #[inline]
    fn one_shot(key: &[u8], data: &[u8]) -> Self::Tag {
        hmac_sha256(key, data)
    }
}

/// Computes `HMAC-SHA-256(key, data)` in one shot (`const`-evaluatable at compile time).
///
/// Full 64-byte message blocks are compressed directly from `data` without intermediate copies.
pub const fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; DIGEST_SIZE] {
    assert!(
        (data.len() as u64) <= SHA256_MAX_INPUT_LEN,
        "HMAC-SHA-256 input exceeds FIPS 180-4 maximum length of 2^64 - 1 bits"
    );

    let (mut inner_state, opad_state) = derive_key_states(key);

    let (blocks, remainder) = data.as_chunks::<BLOCK_SIZE>();
    if !blocks.is_empty() {
        compress_blocks(&mut inner_state, blocks);
    }

    let inner_bit_len = ((BLOCK_SIZE as u64) + (data.len() as u64)) << 3;
    let rem_len = remainder.len();
    let mut pad = [0u8; BLOCK_SIZE];
    let (rem_dst, _) = pad.split_at_mut(rem_len);
    rem_dst.copy_from_slice(remainder);
    pad[rem_len] = 0x80;

    if rem_len >= 56 {
        compress_block(&mut inner_state, &pad);
        pad = [0u8; BLOCK_SIZE];
    }

    write_bit_len_be(&mut pad, inner_bit_len);
    compress_block(&mut inner_state, &pad);
    let inner_digest = encode_digest(&inner_state);

    finalize_outer(opad_state, &inner_digest)
}

/// Computes `HMAC-SHA-256(key, data)` and verifies `expected` in constant time (`const`-compatible).
#[inline]
pub const fn verify_hmac_sha256(
    key: &[u8],
    data: &[u8],
    expected: &[u8; DIGEST_SIZE],
) -> bool {
    let tag = hmac_sha256(key, data);
    ct_eq(&tag, expected)
}

/// Computes `HMAC-SHA-256(key, data)` and verifies a non-empty leftmost-truncated tag
/// (`1..=32` bytes) in constant time per RFC 2104 Section 5 (`const`-compatible).
#[inline]
pub const fn verify_hmac_sha256_truncated(
    key: &[u8],
    data: &[u8],
    expected_prefix: &[u8],
) -> bool {
    let tag = hmac_sha256(key, data);
    ct_verify_truncated(&tag, expected_prefix)
}

/// Derives `(ipad_state, opad_state)` from `key` using a single 64-byte stack buffer.
#[inline]
const fn derive_key_states(key: &[u8]) -> ([u32; 8], [u32; 8]) {
    let mut pad = if key.len() <= BLOCK_SIZE {
        make_ipad_block(key)
    } else {
        let hashed_key = sha256(key);
        make_ipad_block(&hashed_key)
    };

    let mut ipad_state = IV;
    compress_block(&mut ipad_state, &pad);

    flip_ipad_to_opad(&mut pad);
    let mut opad_state = IV;
    compress_block(&mut opad_state, &pad);

    (ipad_state, opad_state)
}

/// Completes the outer `SHA-256` hash `H((K_0 ^ opad) || inner_digest)` in a single block:
/// total outer length is `64 + 32 = 96` bytes (`768` bits), which always fits in one block (`32 < 56`).
#[inline]
const fn finalize_outer(
    mut opad_state: [u32; 8],
    inner_digest: &[u8; DIGEST_SIZE],
) -> [u8; DIGEST_SIZE] {
    const OUTER_BIT_LEN: u64 = ((BLOCK_SIZE as u64) + (DIGEST_SIZE as u64)) << 3;
    let mut block = [0u8; BLOCK_SIZE];
    let (head, _) = block.split_at_mut(DIGEST_SIZE);
    head.copy_from_slice(inner_digest);
    block[DIGEST_SIZE] = 0x80;
    write_bit_len_be(&mut block, OUTER_BIT_LEN);
    compress_block(&mut opad_state, &block);
    encode_digest(&opad_state)
}

#[inline(always)]
const fn write_bit_len_be(block: &mut [u8; BLOCK_SIZE], bit_len: u64) {
    let be = bit_len.to_be_bytes();
    let (_, tail) = block.split_at_mut(56);
    tail.copy_from_slice(&be);
}

#[inline(always)]
const fn encode_digest(state: &[u32; 8]) -> [u8; DIGEST_SIZE] {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = *state;
    let [a0, a1, a2, a3] = s0.to_be_bytes();
    let [b0, b1, b2, b3] = s1.to_be_bytes();
    let [c0, c1, c2, c3] = s2.to_be_bytes();
    let [d0, d1, d2, d3] = s3.to_be_bytes();
    let [e0, e1, e2, e3] = s4.to_be_bytes();
    let [f0, f1, f2, f3] = s5.to_be_bytes();
    let [g0, g1, g2, g3] = s6.to_be_bytes();
    let [h0, h1, h2, h3] = s7.to_be_bytes();
    [
        a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3, e0, e1, e2, e3, f0, f1, f2,
        f3, g0, g1, g2, g3, h0, h1, h2, h3,
    ]
}
