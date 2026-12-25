//! Streaming and one-shot SHA-256 hash implementation (NIST FIPS PUB 180-4).

pub mod compress;

pub use compress::{IV, K, compress_block, compress_blocks};

/// SHA-256 input block size in bytes (512 bits).
pub const BLOCK_SIZE: usize = 64;

/// SHA-256 output digest size in bytes (256 bits).
pub const DIGEST_SIZE: usize = 32;

/// Maximum input length in bytes permitted by FIPS 180-4 (`2^64 - 1` bits = `2^61 - 1` bytes).
pub const MAX_INPUT_LEN: u64 = (1u64 << 61) - 1;

/// Streaming SHA-256 hasher state.
///
/// Footprint is 104 bytes (`8 * 4` state + `64` block buffer + `8` byte counter) with zero
/// heap allocations. The active buffer fill level is always `(bytes_hashed & 63)` (`0..64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; BLOCK_SIZE],
    bytes_hashed: u64,
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new `Sha256` hasher initialized with the standard FIPS 180-4 `IV`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: IV,
            buffer: [0u8; BLOCK_SIZE],
            bytes_hashed: 0,
        }
    }

    /// Constructs a `Sha256` instance from an existing 8-word midstate and the number of
    /// bytes already compressed (`bytes_compressed` must be a multiple of 64 and `<= MAX_INPUT_LEN`).
    #[inline]
    pub const fn from_midstate(state: [u32; 8], bytes_compressed: u64) -> Self {
        assert!(
            bytes_compressed & 63 == 0,
            "SHA-256 midstate byte count must be a multiple of 64"
        );
        assert!(
            bytes_compressed <= MAX_INPUT_LEN,
            "SHA-256 byte count exceeds FIPS 180-4 2^64-1 bit limit"
        );
        Self {
            state,
            buffer: [0u8; BLOCK_SIZE],
            bytes_hashed: bytes_compressed,
        }
    }

    /// Returns the current 8-word chaining state (when `bytes_hashed() % 64 == 0`, this is the
    /// exact midstate of all absorbed blocks).
    #[inline]
    pub const fn midstate(&self) -> [u32; 8] {
        self.state
    }

    /// Returns the total number of message bytes absorbed so far.
    #[inline]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Resets the hasher back to its initial FIPS 180-4 `IV` state.
    #[inline]
    pub const fn reset(&mut self) {
        self.state = IV;
        self.buffer = [0u8; BLOCK_SIZE];
        self.bytes_hashed = 0;
    }

    /// Absorbs `data` into the hash state (`const`-compatible).
    ///
    /// Full 64-byte blocks are compressed directly from `data` without copying through the
    /// internal buffer.
    #[inline]
    pub const fn update(&mut self, mut data: &[u8]) {
        let buffered = (self.bytes_hashed as usize) & 63;
        let new_total = match self.bytes_hashed.checked_add(data.len() as u64) {
            Some(total) if total <= MAX_INPUT_LEN => total,
            _ => panic!("SHA-256 input exceeds FIPS 180-4 maximum length of 2^64 - 1 bits"),
        };
        self.bytes_hashed = new_total;

        if buffered != 0 {
            let needed = BLOCK_SIZE - buffered;
            if data.len() < needed {
                copy_into_block(&mut self.buffer, buffered, data);
                return;
            }
            let (head, tail) = data.split_at(needed);
            copy_into_block(&mut self.buffer, buffered, head);
            compress_block(&mut self.state, &self.buffer);
            data = tail;
        }

        let (blocks, remainder) = data.as_chunks::<BLOCK_SIZE>();
        if !blocks.is_empty() {
            compress_blocks(&mut self.state, blocks);
        }
        if !remainder.is_empty() {
            copy_into_block(&mut self.buffer, 0, remainder);
        }
    }

    /// Absorbs `data` and returns `self` for method chaining.
    #[inline]
    pub const fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Completes FIPS 180-4 §5.1.1 padding and returns the 32-byte big-endian SHA-256 digest.
    #[inline]
    pub const fn finalize(mut self) -> [u8; DIGEST_SIZE] {
        self.finalize_inner()
    }

    /// Completes padding, returns the 32-byte digest, and resets `self` to its initial state.
    #[inline]
    pub const fn finalize_reset(&mut self) -> [u8; DIGEST_SIZE] {
        let digest = self.finalize_inner();
        self.reset();
        digest
    }

    /// Computes the SHA-256 digest of `data` in one shot (`const`-compatible).
    #[inline]
    pub const fn digest(data: &[u8]) -> [u8; DIGEST_SIZE] {
        sha256(data)
    }

    #[inline]
    const fn finalize_inner(&mut self) -> [u8; DIGEST_SIZE] {
        let buffered = (self.bytes_hashed as usize) & 63;
        let bit_len = self.bytes_hashed << 3;

        self.buffer[buffered] = 0x80;

        let mut i = buffered + 1;
        if buffered < 56 {
            while i < 56 {
                self.buffer[i] = 0;
                i += 1;
            }
        } else {
            while i < BLOCK_SIZE {
                self.buffer[i] = 0;
                i += 1;
            }
            compress_block(&mut self.state, &self.buffer);
            let mut j = 0;
            while j < 56 {
                self.buffer[j] = 0;
                j += 1;
            }
        }

        write_bit_len_be(&mut self.buffer, bit_len);
        compress_block(&mut self.state, &self.buffer);

        encode_digest(&self.state)
    }
}

/// Computes the SHA-256 digest of `data` in one shot (`const`-evaluatable at compile time).
///
/// Full 64-byte blocks are compressed directly from `data` without intermediate buffer copies,
/// using only a single 64-byte stack block for final FIPS 180-4 §5.1.1 padding.
pub const fn sha256(data: &[u8]) -> [u8; DIGEST_SIZE] {
    assert!(
        (data.len() as u64) <= MAX_INPUT_LEN,
        "SHA-256 input exceeds FIPS 180-4 maximum length of 2^64 - 1 bits"
    );

    let mut state = IV;
    let (blocks, remainder) = data.as_chunks::<BLOCK_SIZE>();
    if !blocks.is_empty() {
        compress_blocks(&mut state, blocks);
    }

    let bit_len = (data.len() as u64) << 3;
    let rem_len = remainder.len();
    let mut pad = [0u8; BLOCK_SIZE];
    copy_into_block(&mut pad, 0, remainder);
    pad[rem_len] = 0x80;

    if rem_len >= 56 {
        compress_block(&mut state, &pad);
        pad = [0u8; BLOCK_SIZE];
    }

    write_bit_len_be(&mut pad, bit_len);
    compress_block(&mut state, &pad);

    encode_digest(&state)
}

#[inline(always)]
const fn copy_into_block(dst: &mut [u8; BLOCK_SIZE], offset: usize, src: &[u8]) {
    let (_, rest) = dst.split_at_mut(offset);
    let (target, _) = rest.split_at_mut(src.len());
    target.copy_from_slice(src);
}

#[inline(always)]
const fn write_bit_len_be(block: &mut [u8; BLOCK_SIZE], bit_len: u64) {
    let be = bit_len.to_be_bytes();
    block[56] = be[0];
    block[57] = be[1];
    block[58] = be[2];
    block[59] = be[3];
    block[60] = be[4];
    block[61] = be[5];
    block[62] = be[6];
    block[63] = be[7];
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
        a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3,
        e0, e1, e2, e3, f0, f1, f2, f3, g0, g1, g2, g3, h0, h1, h2, h3,
    ]
}

#[cfg(feature = "std")]
impl std::io::Write for Sha256 {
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
impl amplify_io::traits::Write for Sha256 {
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

impl crate::Digest for Sha256 {
    const NAME: &'static str = "SHA-256";

    type Output = [u8; DIGEST_SIZE];
    type Block = [u8; BLOCK_SIZE];

    const BLOCK_SIZE: usize = BLOCK_SIZE;
    const DIGEST_SIZE: usize = DIGEST_SIZE;

    #[inline]
    fn new() -> Self {
        Self::new()
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        Self::update(self, data);
    }

    #[inline]
    fn chain_update(self, data: &[u8]) -> Self {
        Self::chain_update(self, data)
    }

    #[inline]
    fn finalize(self) -> Self::Output {
        Self::finalize(self)
    }

    #[inline]
    fn finalize_reset(&mut self) -> Self::Output {
        Self::finalize_reset(self)
    }

    #[inline]
    fn reset(&mut self) {
        Self::reset(self);
    }

    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        sha256(data)
    }
}

impl crate::MidstateDigest for Sha256 {
    type State = [u32; 8];

    #[inline]
    fn bytes_hashed(&self) -> u64 {
        Self::bytes_hashed(self)
    }

    #[inline]
    fn midstate(&self) -> Self::State {
        Self::midstate(self)
    }

    #[inline]
    fn from_midstate(state: Self::State, bytes_compressed: u64) -> Self {
        Self::from_midstate(state, bytes_compressed)
    }
}

impl crate::Digest32 for Sha256 {}
