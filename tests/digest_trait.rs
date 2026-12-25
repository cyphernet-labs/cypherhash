//! Comprehensive tests for the unified `cypherhash::Digest` and `ByteArray` traits:
//! - Sealed `ByteArray` invariants across arbitrary `[u8; N]` block and digest sizes
//! - Polymorphic streaming, chunk-split invariance, reset, and midstate resumption over `D: Digest`
//! - Generic higher-level constructions written once over `D: Digest` (`MerkleTree`, `HKDF`, `PBKDF2`)
//! - Minimal external `Digest` implementation exercising all default trait methods with `Hmac<D>`

use cypherhash::hmac::{Hmac, SimpleHmac, hmac};
use cypherhash::{
    ByteArray, Digest, HmacDigest, MidstateDigest, Ripemd160, Sha3_256, Sha256, hash, ripemd160,
    sha3_256, sha256,
};

fn check_byte_array<A: ByteArray>(expected_len: usize) {
    assert_eq!(A::LEN, expected_len);
    let z = A::zeroed();
    assert_eq!(z.as_ref().len(), expected_len);
    assert!(z.as_ref().iter().all(|&b| b == 0));

    let mut s = A::splat(0xa5);
    assert_eq!(s.as_ref().len(), expected_len);
    assert!(s.as_ref().iter().all(|&b| b == 0xa5));

    if expected_len > 0 {
        s.as_mut()[0] = 0x5a;
        assert_eq!(s.as_ref()[0], 0x5a);
        assert_ne!(s, z);
    }
}

#[test]
fn byte_array_sealed_trait_properties() {
    check_byte_array::<[u8; 0]>(0);
    check_byte_array::<[u8; 1]>(1);
    check_byte_array::<[u8; 20]>(20);
    check_byte_array::<[u8; 28]>(28);
    check_byte_array::<[u8; 32]>(32);
    check_byte_array::<[u8; 48]>(48);
    check_byte_array::<[u8; 64]>(64);
    check_byte_array::<[u8; 128]>(128);
    check_byte_array::<[u8; 136]>(136);
}

#[test]
fn digest_metadata_and_const_inherent_parity() {
    assert_eq!(Sha256::NAME, "SHA-256");
    assert_eq!(<Sha256 as Digest>::BLOCK_SIZE, 64);
    assert_eq!(<Sha256 as Digest>::DIGEST_SIZE, 32);

    assert_eq!(Sha3_256::NAME, "SHA3-256");
    assert_eq!(<Sha3_256 as Digest>::BLOCK_SIZE, 136);
    assert_eq!(<Sha3_256 as Digest>::DIGEST_SIZE, 32);

    assert_eq!(Ripemd160::NAME, "RIPEMD-160");
    assert_eq!(<Ripemd160 as Digest>::BLOCK_SIZE, 64);
    assert_eq!(<Ripemd160 as Digest>::DIGEST_SIZE, 20);

    // Inherent `digest()` methods remain `const fn` while matching `<D as Digest>::digest` and `hash::<D>`.
    const C_SHA: [u8; 32] = Sha256::digest(b"abc");
    const C_SHA3: [u8; 32] = Sha3_256::digest(b"abc");
    const C_RMD: [u8; 20] = Ripemd160::digest(b"abc");
    assert_eq!(C_SHA, sha256(b"abc"));
    assert_eq!(C_SHA3, sha3_256(b"abc"));
    assert_eq!(C_RMD, ripemd160(b"abc"));
    assert_eq!(<Sha256 as Digest>::digest(b"abc"), C_SHA);
    assert_eq!(<Sha3_256 as Digest>::digest(b"abc"), C_SHA3);
    assert_eq!(<Ripemd160 as Digest>::digest(b"abc"), C_RMD);
    assert_eq!(hash::<Sha256>(b"abc"), C_SHA);
    assert_eq!(hash::<Sha3_256>(b"abc"), C_SHA3);
    assert_eq!(hash::<Ripemd160>(b"abc"), C_RMD);
}

fn verify_generic_digest_laws<D: MidstateDigest + PartialEq + core::fmt::Debug>() {
    assert_eq!(D::BLOCK_SIZE, D::Block::LEN);
    assert_eq!(D::DIGEST_SIZE, D::Output::LEN);
    assert_eq!(D::default(), D::new());
    assert_eq!(D::new().bytes_hashed(), 0);

    let payload: Vec<u8> = (0..520)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(5))
        .collect();

    // 1. One-shot `D::digest`, `digest_concat`, `output_from_slice`, `hash::<D>`, `finalize_reset`, and streaming agree for 0..=520.
    let mut reusable = D::new();
    for len in 0..=520 {
        let msg = &payload[..len];
        let expected = D::digest(msg);
        assert_eq!(hash::<D>(msg), expected);
        assert_eq!(D::output_from_slice(expected.as_ref()), Some(expected));
        assert_eq!(D::output_from_slice(&expected.as_ref()[..D::DIGEST_SIZE - 1]), None);
        if len >= 2 {
            assert_eq!(D::digest_concat([&msg[..len / 2], &msg[len / 2..]]), expected);
        }

        reusable.update(msg);
        assert_eq!(reusable.bytes_hashed(), len as u64);
        assert_eq!(reusable.finalize_reset(), expected);
        assert_eq!(reusable, D::new());
        assert_eq!(reusable.bytes_hashed(), 0);
    }

    // 2. Arbitrary chunk sizes produce identical digests across multiple block boundaries.
    let expected_full = D::digest(&payload);
    for &step in &[1usize, 2, 3, 7, 13, 31, 55, 56, 57, 63, 64, 65, 127, 128, 129, 257] {
        let mut h = D::new();
        for chunk in payload.chunks(step) {
            h.update(chunk);
        }
        assert_eq!(h.bytes_hashed(), payload.len() as u64);
        assert_eq!(h.finalize(), expected_full, "{} step={step}", D::NAME);
    }

    // 3. `midstate()` + `from_midstate()` resumption at every block multiple `0, B, 2B, ..., 8B`.
    let b = D::BLOCK_SIZE;
    for blocks in 0..=(payload.len() / b) {
        let prefix_len = blocks * b;
        let prefix_hasher = D::new().chain_update(&payload[..prefix_len]);
        assert_eq!(prefix_hasher.bytes_hashed(), prefix_len as u64);

        let mid = prefix_hasher.midstate();
        let resumed = D::from_midstate(mid, prefix_len as u64).chain_update(&payload[prefix_len..]);
        assert_eq!(resumed.bytes_hashed(), payload.len() as u64);
        assert_eq!(
            resumed.finalize(),
            expected_full,
            "{} midstate resume at {prefix_len}",
            D::NAME
        );
    }

    // 4. `reset()` discards partial progress cleanly and restores `D::new()`.
    let mut dirty = D::new().chain_update(&payload[..137]);
    assert_eq!(dirty.bytes_hashed(), 137);
    dirty.reset();
    assert_eq!(dirty, D::new());
    assert_eq!(dirty.chain_update(b"fresh").finalize(), D::digest(b"fresh"));
}

#[test]
fn generic_digest_streaming_chunk_and_midstate_laws() {
    verify_generic_digest_laws::<Sha256>();
    verify_generic_digest_laws::<Sha3_256>();
    verify_generic_digest_laws::<Ripemd160>();
}

// ============================================================================
// Generic Cryptographic Constructions Built Exclusively Over `D: Digest`
// ============================================================================

/// Generic binary Merkle tree (`0x00` leaf domain separator, `0x01` internal node separator).
fn merkle_root<D: Digest>(leaves: &[&[u8]]) -> D::Output {
    if leaves.is_empty() {
        return D::digest(&[]);
    }
    let mut level: Vec<D::Output> = leaves
        .iter()
        .map(|leaf| D::new().chain_update(&[0x00]).chain_update(leaf).finalize())
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let parent = D::new()
                .chain_update(&[0x01])
                .chain_update(left.as_ref())
                .chain_update(right.as_ref())
                .finalize();
            next.push(parent);
        }
        level = next;
    }
    level[0]
}

/// Generic IETF RFC 5869 HKDF (`HKDF-Extract` + `HKDF-Expand`) parameterized over any `D: MidstateDigest`.
fn hkdf<D: MidstateDigest>(salt: &[u8], ikm: &[u8], info: &[u8], okm_len: usize) -> Vec<u8> {
    let effective_salt = if salt.is_empty() {
        D::Output::zeroed()
    } else {
        let prk = hmac::<D>(salt, ikm);
        return hkdf_expand::<D>(&prk, info, okm_len);
    };
    let prk = hmac::<D>(effective_salt.as_ref(), ikm);
    hkdf_expand::<D>(&prk, info, okm_len)
}

fn hkdf_expand<D: MidstateDigest>(prk: &D::Output, info: &[u8], okm_len: usize) -> Vec<u8> {
    let n = okm_len.div_ceil(D::DIGEST_SIZE);
    assert!(n <= 255, "RFC 5869 HKDF output too long");
    let mut mac = Hmac::<D>::new(prk.as_ref());
    let mut okm = Vec::with_capacity(n * D::DIGEST_SIZE);
    let mut t_prev: Option<D::Output> = None;

    for i in 1..=n {
        if let Some(prev) = &t_prev {
            mac.update(prev.as_ref());
        }
        mac.update(info);
        mac.update(&[i as u8]);
        let t = mac.finalize_reset();
        okm.extend_from_slice(t.as_ref());
        t_prev = Some(t);
    }
    okm.truncate(okm_len);
    okm
}

/// Generic RFC 8018 `PBKDF2-HMAC-D` parameterized over any `D: MidstateDigest`.
fn pbkdf2<D: MidstateDigest>(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    assert!(iterations >= 1);
    let mut prf = Hmac::<D>::new(password);
    let blocks = dk_len.div_ceil(D::DIGEST_SIZE);
    let mut dk = Vec::with_capacity(blocks * D::DIGEST_SIZE);

    for block_idx in 1..=(blocks as u32) {
        prf.update(salt);
        prf.update(&block_idx.to_be_bytes());
        let mut u = prf.finalize_reset();
        let mut acc = u;

        for _ in 1..iterations {
            prf.update(u.as_ref());
            u = prf.finalize_reset();
            for (a, &b) in acc.as_mut().iter_mut().zip(u.as_ref().iter()) {
                *a ^= b;
            }
        }
        dk.extend_from_slice(acc.as_ref());
    }
    dk.truncate(dk_len);
    dk
}

#[test]
fn generic_merkle_hkdf_and_pbkdf2_over_all_hashes() {
    // 1. Generic Merkle tree works identically for Sha256, Sha3_256, and Ripemd160.
    let leaves: &[&[u8]] = &[b"tx0", b"tx1", b"tx2", b"tx3", b"tx4"];
    let root256 = merkle_root::<Sha256>(leaves);
    let root_sha3 = merkle_root::<Sha3_256>(leaves);
    let root160 = merkle_root::<Ripemd160>(leaves);
    assert_eq!(root256.len(), 32);
    assert_eq!(root_sha3.len(), 32);
    assert_eq!(root160.len(), 20);
    // Changing one leaf changes all Merkle roots.
    let mutated: &[&[u8]] = &[b"tx0", b"tx1", b"tx2_tampered", b"tx3", b"tx4"];
    assert_ne!(merkle_root::<Sha256>(mutated), root256);
    assert_ne!(merkle_root::<Sha3_256>(mutated), root_sha3);
    assert_ne!(merkle_root::<Ripemd160>(mutated), root160);

    // 2. Generic RFC 5869 HKDF Test Case 1 (`Sha256`) + Test Case 3 (`empty salt` -> `D::Output::zeroed()`).
    let ikm1 = [0x0bu8; 22];
    let salt1 = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info1 = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let expected_okm1: [u8; 42] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    ];
    assert_eq!(hkdf::<Sha256>(&salt1, &ikm1, &info1, 42), expected_okm1);

    let expected_okm3: [u8; 42] = [
        0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a,
        0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73,
        0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
    ];
    assert_eq!(hkdf::<Sha256>(&[], &ikm1, &[], 42), expected_okm3);

    // Same generic `hkdf` runs seamlessly over `Sha3_256` and `Ripemd160`!
    let okm_sha3 = hkdf::<Sha3_256>(&salt1, &ikm1, &info1, 50);
    assert_eq!(okm_sha3.len(), 50);
    let okm_rmd = hkdf::<Ripemd160>(&salt1, &ikm1, &info1, 50);
    assert_eq!(okm_rmd.len(), 50);

    // 3. Generic PBKDF2-HMAC-D matches RFC 7914 (`Sha256`) and runs identically for `Sha3_256` and `Ripemd160`.
    let dk256 = pbkdf2::<Sha256>(b"passwd", b"salt", 2, 64);
    let expected_pbkdf2_c2: [u8; 64] = [
        0x2d, 0x41, 0x2f, 0x89, 0x6e, 0x76, 0x68, 0x5e, 0x30, 0xdf, 0x56, 0x9f, 0x0a, 0x74, 0x06,
        0x34, 0xe3, 0x1f, 0x03, 0x1f, 0x74, 0x9d, 0x60, 0x7d, 0x9e, 0x44, 0x21, 0x0b, 0xff, 0xb9,
        0x1a, 0x6a, 0xb6, 0x70, 0xf5, 0x00, 0xc7, 0x88, 0x62, 0x00, 0x19, 0x59, 0xf7, 0xd7, 0xb9,
        0xf9, 0x6a, 0xfb, 0x36, 0x05, 0x70, 0x02, 0x98, 0xac, 0xb1, 0x44, 0x27, 0xe0, 0x23, 0x94,
        0x63, 0xc6, 0x6f, 0x20,
    ];
    assert_eq!(dk256, expected_pbkdf2_c2);
    let dk_sha3 = pbkdf2::<Sha3_256>(b"passwd", b"salt", 16, 48);
    assert_eq!(dk_sha3.len(), 48);
    let dk160 = pbkdf2::<Ripemd160>(b"passwd", b"salt", 16, 48);
    assert_eq!(dk160.len(), 48);
}

fn verify_hmac_trait_surface<H: MidstateDigest>() {
    let payload = b"trait-surface-hmac-message";
    let empty_key_tag = hmac::<H>(&[], payload);

    // `Default`, `Digest::new`, `Digest::update`, `Digest::chain_update`, `Digest::finalize`,
    // `Digest::finalize_reset`, `Digest::reset`, `MidstateDigest::bytes_hashed`, and `HmacDigest::with_key`.
    let mut h = Hmac::<H>::default();
    assert_eq!(<Hmac<H> as Digest>::NAME, "HMAC");
    assert_eq!(<Hmac<H> as MidstateDigest>::bytes_hashed(&h), 0);
    <Hmac<H> as Digest>::update(&mut h, &payload[..9]);
    assert_eq!(<Hmac<H> as MidstateDigest>::bytes_hashed(&h), 9);
    <Hmac<H> as Digest>::reset(&mut h);
    assert_eq!(<Hmac<H> as MidstateDigest>::bytes_hashed(&h), 0);
    <Hmac<H> as Digest>::update(&mut h, payload);
    assert_eq!(<Hmac<H> as Digest>::finalize_reset(&mut h), empty_key_tag);
    assert_eq!(
        <Hmac<H> as Digest>::finalize(<Hmac<H> as Digest>::chain_update(
            <Hmac<H> as Digest>::new(),
            payload
        )),
        empty_key_tag
    );
    assert_eq!(
        <Hmac<H> as Digest>::digest_concat([&payload[..7], &payload[7..]]),
        empty_key_tag
    );
    assert_eq!(
        <Hmac<H> as HmacDigest<H>>::with_key(b"key-bytes")
            .chain_update(payload)
            .finalize(),
        hmac::<H>(b"key-bytes", payload)
    );

    // Same trait surface for `SimpleHmac<H>`.
    let mut s = SimpleHmac::<H>::default();
    assert_eq!(<SimpleHmac<H> as Digest>::NAME, "HMAC");
    <SimpleHmac<H> as Digest>::update(&mut s, payload);
    assert_eq!(<SimpleHmac<H> as Digest>::finalize_reset(&mut s), empty_key_tag);
    assert_eq!(
        <SimpleHmac<H> as Digest>::finalize(<SimpleHmac<H> as Digest>::chain_update(
            <SimpleHmac<H> as Digest>::new(),
            payload
        )),
        empty_key_tag
    );
    assert_eq!(
        SimpleHmac::<H>::mac_concat(b"key-bytes", [&payload[..5], &payload[5..]]),
        hmac::<H>(b"key-bytes", payload)
    );
    assert_eq!(
        <SimpleHmac<H> as HmacDigest<H>>::with_key(b"key-bytes")
            .chain_update(payload)
            .finalize(),
        hmac::<H>(b"key-bytes", payload)
    );
}

#[test]
fn hmac_and_simple_hmac_trait_surfaces_all_hashes() {
    verify_hmac_trait_surface::<Sha256>();
    verify_hmac_trait_surface::<Sha3_256>();
    verify_hmac_trait_surface::<Ripemd160>();
}

// ============================================================================
// Minimal Custom `Digest` Relying on All Default Trait Methods
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct MinimalSpongeHash {
    state: [u64; 4],
    buf: [u8; 32],
    pos: usize,
    total: u64,
}

impl Default for MinimalSpongeHash {
    fn default() -> Self {
        Self::new()
    }
}

impl MinimalSpongeHash {
    fn absorb_block(state: &mut [u64; 4], block: &[u8; 32]) {
        for (i, &chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(chunk);
            state[i] = state[i].rotate_left(17).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            state[(i + 1) & 3] = state[(i + 1) & 3].wrapping_add(state[i]);
        }
    }
}

impl Digest for MinimalSpongeHash {
    const NAME: &'static str = "MinimalSponge-128";

    // Notice: BLOCK_SIZE = 32, DIGEST_SIZE = 16, and `chain_update`, `finalize_reset`,
    // `reset`, and `digest` are ALL inherited from `Digest`'s default methods!
    type Output = [u8; 16];
    type Block = [u8; 32];

    fn new() -> Self {
        Self {
            state: [0x243f_6a88_85a3_08d3, 0x1319_8a2e_0370_7344, 0xa409_3822_299f_31d0, 0x082e_fa98_ec4e_6c89],
            buf: [0u8; 32],
            pos: 0,
            total: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.buf[self.pos] = b;
            self.pos += 1;
            self.total += 1;
            if self.pos == 32 {
                Self::absorb_block(&mut self.state, &self.buf);
                self.buf = [0u8; 32];
                self.pos = 0;
            }
        }
    }

    fn finalize(mut self) -> Self::Output {
        self.buf[self.pos] ^= 0x06;
        self.buf[31] ^= 0x80;
        Self::absorb_block(&mut self.state, &self.buf);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.state[0].to_le_bytes());
        out[8..].copy_from_slice(&self.state[1].to_le_bytes());
        out
    }
}

impl MidstateDigest for MinimalSpongeHash {
    type State = [u64; 4];

    fn bytes_hashed(&self) -> u64 {
        self.total
    }

    fn midstate(&self) -> Self::State {
        assert_eq!(self.pos, 0);
        self.state
    }

    fn from_midstate(state: Self::State, bytes_compressed: u64) -> Self {
        assert_eq!(bytes_compressed % 32, 0);
        Self {
            state,
            buf: [0u8; 32],
            pos: 0,
            total: bytes_compressed,
        }
    }
}

#[test]
fn minimal_custom_digest_default_methods_and_hmac() {
    verify_generic_digest_laws::<MinimalSpongeHash>();

    // Generic `Hmac<MinimalSpongeHash>` works out-of-the-box with 32-byte blocks and 16-byte tags!
    assert_eq!(Hmac::<MinimalSpongeHash>::BLOCK_SIZE, 32);
    assert_eq!(Hmac::<MinimalSpongeHash>::DIGEST_SIZE, 16);

    for klen in [0usize, 1, 16, 31, 32, 33, 97] {
        let key: Vec<u8> = (0..klen).map(|i| (i as u8).wrapping_mul(41)).collect();
        let msg = b"Testing non-Merkle-Damgard 32-byte rate sponge with generic Hmac<H>!";

        // Manual RFC 2104 reference for B = 32, L = 16:
        let mut k0 = [0u8; 32];
        if key.len() <= 32 {
            k0[..key.len()].copy_from_slice(&key);
        } else {
            k0[..16].copy_from_slice(&MinimalSpongeHash::digest(&key));
        }
        let mut ipad_msg = k0.map(|b| b ^ 0x36).to_vec();
        ipad_msg.extend_from_slice(msg);
        let inner = MinimalSpongeHash::digest(&ipad_msg);
        let mut opad_msg = k0.map(|b| b ^ 0x5c).to_vec();
        opad_msg.extend_from_slice(&inner);
        let expected = MinimalSpongeHash::digest(&opad_msg);

        assert_eq!(hmac::<MinimalSpongeHash>(&key, msg), expected);
        let mut mac = Hmac::<MinimalSpongeHash>::new(&key);
        mac.update(&msg[..19]);
        mac.update(&msg[19..]);
        assert!(mac.verify_reset(&expected));
        assert_eq!(mac.chain_update(msg).finalize(), expected);
    }
}
