//! Streaming and one-shot SHA3-256 hash implementation (NIST FIPS PUB 202).

/// SHA3-256 input absorption rate (block size) in bytes (`1088` bits).
pub const BLOCK_SIZE: usize = 136;

/// SHA3-256 output digest size in bytes (`256` bits).
pub const DIGEST_SIZE: usize = 32;

/// The 24 Keccak-f[1600] round constants computed at compile time via the NIST FIPS 202 §3.2.5
/// Algorithm 5 LFSR (`rc`), avoiding magic lookup tables.
pub const KECCAK_RC: [u64; 24] = {
    let mut table = [0u64; 24];
    let mut state = 1u8;
    let mut round = 0;
    while round < 24 {
        let mut rc = 0u64;
        let mut j = 0u32;
        while j <= 6 {
            if state & 1 != 0 {
                rc |= 1u64 << ((1u32 << j) - 1);
            }
            let msb = (state & 0x80) != 0;
            state <<= 1;
            if msb {
                state ^= 0x71;
            }
            j += 1;
        }
        table[round] = rc;
        round += 1;
    }
    table
};

/// Applies the 24-round Keccak-f[1600] permutation (NIST FIPS 202 §3.3) in place.
pub const fn keccak_f1600(state: &mut [u64; 25]) {
    let mut round = 0;
    while round < 24 {
        // θ (theta)
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            x += 1;
        }
        let mut d = [0u64; 5];
        x = 0;
        while x < 5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            let mut y = 0;
            while y < 5 {
                state[x + 5 * y] ^= d[x];
                y += 1;
            }
            x += 1;
        }

        // ρ (rho) and π (pi)
        let mut cur_x = 1usize;
        let mut cur_y = 0usize;
        let mut current = state[1];
        let mut t = 0u32;
        while t < 24 {
            let next_x = cur_y;
            let next_y = (2 * cur_x + 3 * cur_y) % 5;
            let idx = next_x + 5 * next_y;
            let rot = ((t + 1) * (t + 2) / 2) % 64;
            let tmp = state[idx];
            state[idx] = current.rotate_left(rot);
            current = tmp;
            cur_x = next_x;
            cur_y = next_y;
            t += 1;
        }

        // χ (chi)
        let mut y = 0;
        while y < 5 {
            let row = 5 * y;
            let r0 = state[row];
            let r1 = state[row + 1];
            let r2 = state[row + 2];
            let r3 = state[row + 3];
            let r4 = state[row + 4];
            state[row] = r0 ^ ((!r1) & r2);
            state[row + 1] = r1 ^ ((!r2) & r3);
            state[row + 2] = r2 ^ ((!r3) & r4);
            state[row + 3] = r3 ^ ((!r4) & r0);
            state[row + 4] = r4 ^ ((!r0) & r1);
            y += 1;
        }

        // ι (iota)
        state[0] ^= KECCAK_RC[round];
        round += 1;
    }
}

/// Streaming SHA3-256 hasher state (`Keccak[512](M || 01, 256)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha3_256 {
    state: [u64; 25],
    buffer: [u8; BLOCK_SIZE],
    bytes_hashed: u64,
}

impl Default for Sha3_256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha3_256 {
    /// Creates a new `Sha3_256` hasher initialized to the all-zero Keccak state.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: [0u64; 25],
            buffer: [0u8; BLOCK_SIZE],
            bytes_hashed: 0,
        }
    }

    /// Constructs a `Sha3_256` instance from an existing 25-lane sponge state and the number of
    /// bytes already absorbed (`bytes_compressed` must be a multiple of [`BLOCK_SIZE`]).
    #[inline]
    pub const fn from_midstate(state: [u64; 25], bytes_compressed: u64) -> Self {
        assert!(
            bytes_compressed.is_multiple_of(BLOCK_SIZE as u64),
            "SHA3-256 midstate byte count must be a multiple of 136"
        );
        Self {
            state,
            buffer: [0u8; BLOCK_SIZE],
            bytes_hashed: bytes_compressed,
        }
    }

    /// Returns the current 25-lane Keccak sponge state.
    #[inline]
    pub const fn midstate(&self) -> [u64; 25] {
        self.state
    }

    /// Returns the total number of message bytes absorbed so far.
    #[inline]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Resets the hasher back to its initial all-zero state.
    #[inline]
    pub const fn reset(&mut self) {
        *self = Self::new();
    }

    /// Absorbs `data` into the sponge state (`const`-compatible).
    #[inline]
    pub const fn update(&mut self, mut data: &[u8]) {
        let buffered = (self.bytes_hashed % (BLOCK_SIZE as u64)) as usize;
        let new_total = match self.bytes_hashed.checked_add(data.len() as u64) {
            Some(total) => total,
            None => panic!("SHA3-256 input byte counter overflow"),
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
            absorb_block(&mut self.state, &self.buffer);
            self.buffer = [0u8; BLOCK_SIZE];
            data = tail;
        }

        let (blocks, remainder) = data.as_chunks::<BLOCK_SIZE>();
        let mut i = 0;
        while i < blocks.len() {
            absorb_block(&mut self.state, &blocks[i]);
            i += 1;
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

    /// Completes FIPS 202 domain-separation padding (`0x06 ... 0x80`) and returns the 32-byte
    /// SHA3-256 digest.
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

    /// Computes the SHA3-256 digest of `data` in one shot (`const`-compatible).
    #[inline]
    pub const fn digest(data: &[u8]) -> [u8; DIGEST_SIZE] {
        sha3_256(data)
    }

    #[inline]
    const fn finalize_inner(&mut self) -> [u8; DIGEST_SIZE] {
        let buffered = (self.bytes_hashed % (BLOCK_SIZE as u64)) as usize;
        let mut pad = [0u8; BLOCK_SIZE];
        let (partial, _) = self.buffer.split_at(buffered);
        copy_into_block(&mut pad, 0, partial);
        pad[buffered] ^= 0x06;
        pad[BLOCK_SIZE - 1] ^= 0x80;
        absorb_block(&mut self.state, &pad);
        encode_digest(&self.state)
    }
}

/// Computes NIST FIPS 202 SHA3-256 (`Keccak[512](M || 01, 256)`) in pure safe `const` Rust.
pub const fn sha3_256(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut state = [0u64; 25];
    let (blocks, remainder) = data.as_chunks::<BLOCK_SIZE>();
    let mut i = 0;
    while i < blocks.len() {
        absorb_block(&mut state, &blocks[i]);
        i += 1;
    }

    let mut tail = [0u8; BLOCK_SIZE];
    copy_into_block(&mut tail, 0, remainder);
    tail[remainder.len()] ^= 0x06;
    tail[BLOCK_SIZE - 1] ^= 0x80;
    absorb_block(&mut state, &tail);
    encode_digest(&state)
}

#[inline(always)]
const fn absorb_block(state: &mut [u64; 25], block: &[u8; BLOCK_SIZE]) {
    let mut lane = 0;
    while lane < BLOCK_SIZE / 8 {
        let b = lane * 8;
        state[lane] ^= u64::from_le_bytes([
            block[b],
            block[b + 1],
            block[b + 2],
            block[b + 3],
            block[b + 4],
            block[b + 5],
            block[b + 6],
            block[b + 7],
        ]);
        lane += 1;
    }
    keccak_f1600(state);
}

#[inline(always)]
const fn copy_into_block(dst: &mut [u8; BLOCK_SIZE], offset: usize, src: &[u8]) {
    let (_, rest) = dst.split_at_mut(offset);
    let (target, _) = rest.split_at_mut(src.len());
    target.copy_from_slice(src);
}

#[inline(always)]
const fn encode_digest(state: &[u64; 25]) -> [u8; DIGEST_SIZE] {
    let mut out = [0u8; DIGEST_SIZE];
    let mut w = 0;
    while w < 4 {
        let word = state[w].to_le_bytes();
        let mut k = 0;
        while k < 8 {
            out[w * 8 + k] = word[k];
            k += 1;
        }
        w += 1;
    }
    out
}

#[cfg(feature = "std")]
impl std::io::Write for Sha3_256 {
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
impl amplify_io::traits::Write for Sha3_256 {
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

impl crate::Digest for Sha3_256 {
    const NAME: &'static str = "SHA3-256";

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
        sha3_256(data)
    }
}

impl crate::MidstateDigest for Sha3_256 {
    type State = [u64; 25];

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

impl crate::Digest32 for Sha3_256 {}
