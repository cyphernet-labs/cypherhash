//! Integration tests compiled strictly under `#![no_std]` with no `alloc` crate, verifying
//! that `cypherhash` works purely on stack memory across all algorithms, traits, constants,
//! and optional `amplify_io` streaming interfaces.

#![no_std]

use core::fmt::Write as _;
use core::mem::size_of;

use cypherhash::hmac::{
    Hmac, HmacRipemd160, HmacSha3_256, HmacSha256, IPAD, OPAD, SimpleHmac, ct_eq, hmac,
    hmac_ripemd160, hmac_sha3_256, hmac_sha256, verify_hmac, verify_hmac_ripemd160,
    verify_hmac_ripemd160_truncated, verify_hmac_sha3_256, verify_hmac_sha3_256_truncated,
    verify_hmac_sha256, verify_hmac_sha256_truncated, verify_hmac_slice, verify_hmac_truncated,
};
use cypherhash::ripemd160::{
    self, IV as RMD_IV, Ripemd160, compress_block as rmd_compress_block,
    compress_blocks as rmd_compress_blocks, ripemd160,
};
use cypherhash::sha256::{
    self, IV as SHA_IV, K as SHA_K, Sha256, compress_block as sha_compress_block,
    compress_blocks as sha_compress_blocks, sha256,
};
use cypherhash::sha3_256::{self, KECCAK_RC, Sha3_256, keccak_f1600, sha3_256};
use cypherhash::{ByteArray, Digest, Digest20, Digest32, MidstateDigest, hash, zeroize_bytes};

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    }
}

const fn hex<const N: usize>(s: &[u8]) -> [u8; N] {
    assert!(s.len() == N * 2, "hex length mismatch");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (hex_nibble(s[2 * i]) << 4) | hex_nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmtBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap()
    }
}

impl<const N: usize> core::fmt::Write for StackFmtBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[test]
fn no_std_sha256_const_oneshot_streaming_and_midstate() {
    const EMPTY: [u8; 32] = sha256(b"");
    const ABC: [u8; 32] = sha256(b"abc");
    const STREAMING_CONST: [u8; 32] = Sha256::new()
        .chain_update(b"abcdbcdecdefdefgefghfghighij")
        .chain_update(b"hijkijkljklmklmnlmnomnopnopq")
        .finalize();
    const MULTIBLOCK: [u8; 32] = sha256(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
    );

    assert_eq!(
        EMPTY,
        hex::<32>(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        ABC,
        hex::<32>(b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        STREAMING_CONST,
        hex::<32>(b"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
    assert_eq!(
        MULTIBLOCK,
        hex::<32>(b"cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")
    );
    assert_eq!(Sha256::digest(b"abc"), ABC);
    assert_eq!(SHA_IV[0], 0x6a09_e667);
    assert_eq!(SHA_K[63], 0xc671_78f2);

    assert_eq!(
        sha256(&[0u8; 55]),
        hex::<32>(b"02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7")
    );
    assert_eq!(
        sha256(&[0u8; 56]),
        hex::<32>(b"d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb")
    );
    assert_eq!(
        sha256(&[0u8; 64]),
        hex::<32>(b"f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b")
    );
    assert_eq!(
        sha256(&[0u8; 128]),
        hex::<32>(b"38723a2e5e8a17aa7950dc008209944e898f69a7bd10a23c839d341e935fd5ca")
    );

    let mut payload = [0u8; 200];
    let mut i = 0;
    while i < payload.len() {
        payload[i] = (i as u8).wrapping_mul(37).wrapping_add(3);
        i += 1;
    }
    let expected = sha256(&payload);

    for step in [1usize, 3, 7, 13, 31, 55, 56, 63, 64, 65] {
        let mut hasher = Sha256::new();
        for chunk in payload.chunks(step) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.bytes_hashed(), 200);
        assert_eq!(hasher.finalize_reset(), expected);
        assert_eq!(hasher.bytes_hashed(), 0);
        assert_eq!(hasher, Sha256::default());
    }

    let mut prefix = Sha256::new();
    prefix.update(&payload[..128]);
    let mid = prefix.midstate();
    assert_eq!(
        Sha256::from_midstate(mid, 128)
            .chain_update(&payload[128..])
            .finalize(),
        expected
    );

    let mut raw_blocks = SHA_IV;
    let (blocks, _) = payload[..128].as_chunks::<{ sha256::BLOCK_SIZE }>();
    sha_compress_blocks(&mut raw_blocks, blocks);
    assert_eq!(raw_blocks, mid);

    let mut raw_single = SHA_IV;
    sha_compress_block(&mut raw_single, &blocks[0]);
    sha_compress_block(&mut raw_single, &blocks[1]);
    assert_eq!(raw_single, mid);

    prefix.reset();
    assert_eq!(prefix.bytes_hashed(), 0);
    assert_eq!(prefix.chain_update(b"abc").finalize(), ABC);
}

#[test]
fn no_std_ripemd160_const_oneshot_streaming_and_hash160() {
    const EMPTY: [u8; 20] = ripemd160(b"");
    const ABC: [u8; 20] = ripemd160(b"abc");
    const STREAMING_CONST: [u8; 20] = Ripemd160::new()
        .chain_update(b"abcdbcdecdefdefgefghfghighij")
        .chain_update(b"hijkijkljklmklmnlmnomnopnopq")
        .finalize();
    const HASH160_ABC: [u8; 20] = ripemd160(&sha256(b"abc"));

    assert_eq!(
        EMPTY,
        hex::<20>(b"9c1185a5c5e9fc54612808977ee8f548b2258d31")
    );
    assert_eq!(ABC, hex::<20>(b"8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"));
    assert_eq!(
        STREAMING_CONST,
        hex::<20>(b"12a053384a9c0c88e405a06c27dcf49ada62eb2b")
    );
    assert_eq!(
        HASH160_ABC,
        hex::<20>(b"bb1be98c142444d7a56aa3981c3942a978e4dc33")
    );
    assert_eq!(Ripemd160::digest(b"abc"), ABC);
    assert_eq!(RMD_IV[0], 0x6745_2301);

    assert_eq!(
        ripemd160(&[0u8; 55]),
        hex::<20>(b"e323d78db60afc7404def79abb82b8fb73591037")
    );
    assert_eq!(
        ripemd160(&[0u8; 56]),
        hex::<20>(b"7724d7cdbbe24a75a58958d784e3a325ce0e9c7c")
    );
    assert_eq!(
        ripemd160(&[0u8; 64]),
        hex::<20>(b"9b8ccc2f374ae313a914763cc9cdfb47bfe1c229")
    );
    assert_eq!(
        ripemd160(&[0u8; 128]),
        hex::<20>(b"4300a157335cb7c9fc9423e011d7dd51090d093f")
    );

    let mut payload = [0u8; 200];
    let mut i = 0;
    while i < payload.len() {
        payload[i] = (i as u8).wrapping_mul(41).wrapping_add(7);
        i += 1;
    }
    let expected = ripemd160(&payload);

    for step in [1usize, 3, 7, 20, 31, 55, 56, 63, 64, 65] {
        let mut hasher = Ripemd160::new();
        for chunk in payload.chunks(step) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.bytes_hashed(), 200);
        assert_eq!(hasher.finalize_reset(), expected);
        assert_eq!(hasher.bytes_hashed(), 0);
        assert_eq!(hasher, Ripemd160::default());
    }

    let mut prefix = Ripemd160::new();
    prefix.update(&payload[..128]);
    let mid = prefix.midstate();
    assert_eq!(
        Ripemd160::from_midstate(mid, 128)
            .chain_update(&payload[128..])
            .finalize(),
        expected
    );

    let mut raw_blocks = RMD_IV;
    let (blocks, _) = payload[..128].as_chunks::<{ ripemd160::BLOCK_SIZE }>();
    rmd_compress_blocks(&mut raw_blocks, blocks);
    assert_eq!(raw_blocks, mid);

    let mut raw_single = RMD_IV;
    rmd_compress_block(&mut raw_single, &blocks[0]);
    rmd_compress_block(&mut raw_single, &blocks[1]);
    assert_eq!(raw_single, mid);

    prefix.reset();
    assert_eq!(prefix.bytes_hashed(), 0);
    assert_eq!(prefix.chain_update(b"abc").finalize(), ABC);
}

#[test]
fn no_std_sha3_256_const_oneshot_streaming_and_midstate() {
    const EMPTY: [u8; 32] = sha3_256(b"");
    const ABC: [u8; 32] = Sha3_256::digest(b"abc");

    assert_eq!(
        EMPTY,
        hex::<32>(b"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
    assert_eq!(
        ABC,
        hex::<32>(b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    assert_eq!(Sha3_256::digest(b"abc"), ABC);
    assert_eq!(KECCAK_RC[0], 0x0000_0000_0000_0001);
    assert_eq!(KECCAK_RC[23], 0x8000_0000_8000_8008);

    let mut state = [0u64; 25];
    keccak_f1600(&mut state);
    assert_ne!(state, [0u64; 25]);

    assert_eq!(
        sha3_256(&[b'a'; 135]),
        hex::<32>(b"8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9")
    );
    assert_eq!(
        sha3_256(&[b'a'; 136]),
        hex::<32>(b"3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1")
    );

    let mut payload = [0u8; 300];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(43).wrapping_add(9);
    }
    let expected = sha3_256(&payload);

    for step in [1usize, 7, 64, 135, 136, 137] {
        let mut hasher = Sha3_256::default();
        for chunk in payload.chunks(step) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.bytes_hashed(), 300);
        assert_eq!(hasher.finalize_reset(), expected);
        assert_eq!(hasher.bytes_hashed(), 0);
    }

    let prefix = Sha3_256::new().chain_update(&payload[..136]);
    assert_eq!(
        Sha3_256::from_midstate(prefix.midstate(), 136)
            .chain_update(&payload[136..])
            .finalize(),
        expected
    );

    // Confirm marker traits and zeroize_bytes work in strict `no_std`.
    fn is_d20<D: Digest20>() {}
    fn is_d32<D: Digest32>() {}
    is_d20::<Ripemd160>();
    is_d32::<Sha256>();
    is_d32::<Sha3_256>();

    let mut secret = [0xa5u8; 32];
    zeroize_bytes(&mut secret);
    assert_eq!(secret, [0u8; 32]);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StackXorDigest {
    state: [u64; 2],
    buf: [u8; 32],
    pos: usize,
    total: u64,
}

impl Default for StackXorDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl StackXorDigest {
    fn mix(state: &mut [u64; 2], block: &[u8; 32]) {
        let (words, _) = block.as_chunks::<8>();
        for (idx, &w_bytes) in words.iter().enumerate() {
            let w = u64::from_le_bytes(w_bytes);
            let slot = idx & 1;
            state[slot] ^= w.rotate_left((idx as u32 * 7) + 3);
            state[slot] = state[slot].wrapping_mul(0x9e37_79b9_7f4a_7c15);
            state[slot ^ 1] = state[slot ^ 1].wrapping_add(state[slot].rotate_right(11));
        }
    }
}

impl Digest for StackXorDigest {
    const NAME: &'static str = "StackXor-128";
    type Output = [u8; 16];
    type Block = [u8; 32];

    fn new() -> Self {
        Self {
            state: [0x243f_6a88_85a3_08d3, 0x1319_8a2e_0370_7344],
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
                Self::mix(&mut self.state, &self.buf);
                self.buf = [0u8; 32];
                self.pos = 0;
            }
        }
    }

    fn finalize(mut self) -> Self::Output {
        self.buf[self.pos] ^= 0x80;
        self.buf[31] ^= (self.total & 0xff) as u8;
        Self::mix(&mut self.state, &self.buf);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.state[0].to_le_bytes());
        out[8..].copy_from_slice(&self.state[1].to_le_bytes());
        out
    }
}

impl MidstateDigest for StackXorDigest {
    type State = [u64; 2];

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

fn verify_byte_array_no_alloc<A: ByteArray>(expected_len: usize) {
    assert_eq!(A::LEN, expected_len);
    let zero = A::zeroed();
    assert_eq!(zero.as_ref().len(), expected_len);
    assert!(zero.as_ref().iter().all(|&b| b == 0));

    let mut filled = A::splat(0x5a);
    assert_eq!(filled.as_ref().len(), expected_len);
    assert!(filled.as_ref().iter().all(|&b| b == 0x5a));
    if expected_len > 0 {
        filled.as_mut()[0] = 0xa5;
        assert_eq!(filled.as_ref()[0], 0xa5);
        assert_ne!(filled, zero);
    }
}

fn verify_digest_laws_no_alloc<D: MidstateDigest + PartialEq + core::fmt::Debug>() {
    assert_eq!(D::BLOCK_SIZE, D::Block::LEN);
    assert_eq!(D::DIGEST_SIZE, D::Output::LEN);
    assert_eq!(D::default(), D::new());
    assert_eq!(D::new().bytes_hashed(), 0);

    let mut buf = [0u8; 260];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(5);
    }

    let expected_full = D::digest(&buf);
    assert_eq!(hash::<D>(&buf), expected_full);

    for step in [1usize, 5, 17, 31, 32, 55, 56, 63, 64, 65, 129] {
        let mut h = D::new();
        for chunk in buf.chunks(step) {
            h.update(chunk);
        }
        assert_eq!(h.bytes_hashed(), buf.len() as u64);
        assert_eq!(h.finalize_reset(), expected_full);
        assert_eq!(h, D::new());
    }

    let b = D::BLOCK_SIZE;
    for blocks in 0..=(buf.len() / b) {
        let prefix_len = blocks * b;
        let prefix = D::new().chain_update(&buf[..prefix_len]);
        let resumed =
            D::from_midstate(prefix.midstate(), prefix_len as u64).chain_update(&buf[prefix_len..]);
        assert_eq!(resumed.finalize(), expected_full);
    }
}

fn hkdf_no_alloc<D: MidstateDigest, const OKM_LEN: usize>(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> [u8; OKM_LEN] {
    let prk = if salt.is_empty() {
        let zero_salt = D::Output::zeroed();
        hmac::<D>(zero_salt.as_ref(), ikm)
    } else {
        hmac::<D>(salt, ikm)
    };

    let mut expander = Hmac::<D>::new(prk.as_ref());
    let mut okm = [0u8; OKM_LEN];
    let mut prev = D::Output::zeroed();
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter = 1u8;

    while offset < OKM_LEN {
        if has_prev {
            expander.update(prev.as_ref());
        }
        expander.update(info);
        expander.update(&[counter]);
        let block = expander.finalize_reset();
        let take = (OKM_LEN - offset).min(D::DIGEST_SIZE);
        okm[offset..offset + take].copy_from_slice(&block.as_ref()[..take]);
        prev = block;
        has_prev = true;
        offset += take;
        counter += 1;
    }
    okm
}

fn merkle_root_4_no_alloc<D: Digest>(leaves: [&[u8]; 4]) -> D::Output {
    let n0 = D::new()
        .chain_update(&[0x00])
        .chain_update(leaves[0])
        .finalize();
    let n1 = D::new()
        .chain_update(&[0x00])
        .chain_update(leaves[1])
        .finalize();
    let n2 = D::new()
        .chain_update(&[0x00])
        .chain_update(leaves[2])
        .finalize();
    let n3 = D::new()
        .chain_update(&[0x00])
        .chain_update(leaves[3])
        .finalize();

    let left = D::new()
        .chain_update(&[0x01])
        .chain_update(n0.as_ref())
        .chain_update(n1.as_ref())
        .finalize();
    let right = D::new()
        .chain_update(&[0x01])
        .chain_update(n2.as_ref())
        .chain_update(n3.as_ref())
        .finalize();

    D::new()
        .chain_update(&[0x01])
        .chain_update(left.as_ref())
        .chain_update(right.as_ref())
        .finalize()
}

#[test]
fn no_std_digest_and_byte_array_generic_constructions() {
    verify_byte_array_no_alloc::<[u8; 0]>(0);
    verify_byte_array_no_alloc::<[u8; 16]>(16);
    verify_byte_array_no_alloc::<[u8; 20]>(20);
    verify_byte_array_no_alloc::<[u8; 32]>(32);
    verify_byte_array_no_alloc::<[u8; 64]>(64);
    verify_byte_array_no_alloc::<[u8; 128]>(128);

    verify_digest_laws_no_alloc::<Sha256>();
    verify_digest_laws_no_alloc::<Sha3_256>();
    verify_digest_laws_no_alloc::<Ripemd160>();
    verify_digest_laws_no_alloc::<StackXorDigest>();

    // Stack-only RFC 5869 HKDF Case 1 & Case 3 over `Sha256` and generic `Ripemd160`.
    let ikm = [0x0bu8; 22];
    let salt = [
        0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    assert_eq!(
        hkdf_no_alloc::<Sha256, 42>(&salt, &ikm, &info),
        hex::<42>(
            b"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
    assert_eq!(
        hkdf_no_alloc::<Sha256, 42>(&[], &ikm, &[]),
        hex::<42>(
            b"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        )
    );
    let rmd_okm = hkdf_no_alloc::<Ripemd160, 50>(&salt, &ikm, &info);
    assert_ne!(rmd_okm, [0u8; 50]);

    // Stack-only Merkle tree over `Sha256`, `Ripemd160`, and custom `StackXorDigest`.
    let root256 = merkle_root_4_no_alloc::<Sha256>([b"a", b"b", b"c", b"d"]);
    let root256_tampered = merkle_root_4_no_alloc::<Sha256>([b"a", b"b", b"c", b"e"]);
    assert_ne!(root256, root256_tampered);

    let root160 = merkle_root_4_no_alloc::<Ripemd160>([b"a", b"b", b"c", b"d"]);
    let root160_tampered = merkle_root_4_no_alloc::<Ripemd160>([b"a", b"x", b"c", b"d"]);
    assert_ne!(root160, root160_tampered);

    let custom_tag = hmac::<StackXorDigest>(&[0x42u8; 45], b"no-alloc custom digest hmac");
    assert!(verify_hmac::<StackXorDigest>(
        &[0x42u8; 45],
        b"no-alloc custom digest hmac",
        &custom_tag
    ));
}

#[test]
fn no_std_hmac_rfc4231_rfc2286_truncation_and_ct_eq() {
    assert_eq!(IPAD, 0x36);
    assert_eq!(OPAD, 0x5c);

    const CT_OK: bool = ct_eq(b"cypherhash-no-std", b"cypherhash-no-std");
    const CT_BAD: bool = !ct_eq(b"cypherhash-no-std", b"cypherhash-no-stc");
    const CT_LEN: bool = !ct_eq(b"short", b"longer");
    const { assert!(CT_OK && CT_BAD && CT_LEN) };

    // RFC 4231 HMAC-SHA-256 Cases 1, 2, 5, 6, 7
    let t1 = hex::<32>(b"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(hmac_sha256(&[0x0b; 20], b"Hi There"), t1);
    assert!(verify_hmac_sha256(&[0x0b; 20], b"Hi There", &t1));

    let t2 = hex::<32>(b"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    assert_eq!(hmac::<Sha256>(b"Jefe", b"what do ya want for nothing?"), t2);

    let t5_prefix = hex::<16>(b"a3b6167473100ee06e0c796c2955552b");
    assert!(verify_hmac_sha256_truncated(
        &[0x0c; 20],
        b"Test With Truncation",
        &t5_prefix
    ));
    assert!(!verify_hmac_sha256_truncated(
        &[0x0c; 20],
        b"Test With Truncation",
        b""
    ));

    let t6 = hex::<32>(b"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    assert_eq!(
        hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        t6
    );

    let long_msg = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let t7 = hex::<32>(b"9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    assert_eq!(hmac_sha256(&[0xaa; 131], long_msg), t7);

    // Streaming, reset, key_states, clone fork, and tag verification without heap allocation
    let mut mac256 = HmacSha256::new(&[0xaa; 131]);
    mac256.update(&long_msg[..64]);
    let mut fork256 = mac256.clone();
    mac256.update(&long_msg[64..]);
    assert_eq!(mac256.bytes_hashed(), long_msg.len() as u64);
    assert!(mac256.verify_reset(&t7));
    assert_eq!(mac256.bytes_hashed(), 0);
    assert!(mac256.chain_update(long_msg).verify(&t7));

    fork256.reset();
    let (ipad256, opad256) = fork256.key_states();
    assert_eq!(
        Hmac::<Sha256>::from_key_states(ipad256, opad256)
            .chain_update(long_msg)
            .finalize(),
        t7
    );

    // Bit-flip, slice, and overlong rejection checks using stack buffers
    let mut forged = t7;
    forged[31] ^= 0x01;
    assert!(!verify_hmac::<Sha256>(&[0xaa; 131], long_msg, &forged));
    assert!(!verify_hmac_slice::<Sha256>(
        &[0xaa; 131],
        long_msg,
        &forged
    ));
    assert!(verify_hmac_slice::<Sha256>(&[0xaa; 131], long_msg, &t7));
    assert!(!verify_hmac_slice::<Sha256>(
        &[0xaa; 131],
        long_msg,
        &t7[..16]
    ));
    let mut overlong256 = [0u8; 33];
    overlong256[..32].copy_from_slice(&t7);
    assert!(!verify_hmac_truncated::<Sha256>(
        &[0xaa; 131],
        long_msg,
        &overlong256
    ));
    assert!(!verify_hmac_slice::<Sha256>(
        &[0xaa; 131],
        long_msg,
        &overlong256
    ));

    // RFC 2286 HMAC-RIPEMD-160 Cases 1, 2, 5, 6, 7
    let r1 = hex::<20>(b"24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668");
    assert_eq!(hmac_ripemd160(&[0x0b; 20], b"Hi There"), r1);
    assert!(verify_hmac_ripemd160(&[0x0b; 20], b"Hi There", &r1));

    let r5_prefix = hex::<12>(b"7619693978f91d90539ae786");
    assert!(verify_hmac_ripemd160_truncated(
        &[0x0c; 20],
        b"Test With Truncation",
        &r5_prefix
    ));
    assert!(!verify_hmac_ripemd160_truncated(
        &[0x0c; 20],
        b"Test With Truncation",
        b""
    ));

    let r7_msg = b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data";
    let r7 = hex::<20>(b"69ea60798d71616cce5fd0871e23754cd75d5a0a");
    let mut mac160 = HmacRipemd160::new(&[0xaa; 80]);
    for chunk in r7_msg.chunks(13) {
        mac160.update(chunk);
    }
    assert!(mac160.verify_reset(&r7));
    assert!(verify_hmac_truncated::<Ripemd160>(
        &[0xaa; 80],
        r7_msg,
        &r7[..12]
    ));

    // Official NIST CSRC HMAC-SHA3-256 Sample #1 (K < B) & Sample #4 (truncated 16B)
    let mut k32 = [0u8; 32];
    for (i, b) in k32.iter_mut().enumerate() {
        *b = i as u8;
    }
    let m1 = b"Sample message for keylen<blocklen";
    let expected1 =
        hex::<32>(b"4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205");
    assert_eq!(hmac_sha3_256(&k32, m1), expected1);
    assert_eq!(SimpleHmac::<Sha3_256>::mac(k32, m1), expected1);
    assert!(verify_hmac_sha3_256(&k32, m1, &expected1));

    let m4 = b"Sample message for keylen<blocklen, with truncated tag";
    let expected4_trunc = hex::<16>(b"c8dc7148d8c1423aa549105dafdf9cad");
    assert!(verify_hmac_sha3_256_truncated(&k32, m4, &expected4_trunc));
    assert!(!verify_hmac_sha3_256_truncated(&k32, m4, b""));
    assert!(
        HmacSha3_256::new(&k32)
            .chain_update(m4)
            .verify_truncated(&expected4_trunc)
    );
}

#[test]
fn no_std_footprints_and_debug_without_alloc() {
    assert_eq!(size_of::<Sha256>(), 104);
    assert!(size_of::<Ripemd160>() <= 96);
    assert_eq!(size_of::<Hmac<Sha256>>(), 168);
    assert!(size_of::<Hmac<Ripemd160>>() <= 136);

    let secret = b"NO_STD_NO_ALLOC_SECRET_KEY_MATERIAL_9876543210";
    let mut mac = HmacSha256::new(secret);
    mac.update(b"payload");

    let mut dbg = StackFmtBuf::<256>::new();
    core::write!(dbg, "{mac:?}").unwrap();
    let s = dbg.as_str();
    assert!(s.contains("Hmac"));
    assert!(s.contains("SHA-256"));
    assert!(s.contains("bytes_hashed: 7"));
    assert!(!s.contains("ipad_state"));
    assert!(!s.contains("opad_state"));
    assert!(!s.contains("NO_STD_NO_ALLOC_SECRET"));

    let mut sha_dbg = StackFmtBuf::<512>::new();
    core::write!(sha_dbg, "{:?}", Sha256::new()).unwrap();
    assert!(sha_dbg.as_str().contains("Sha256"));

    let mut rmd_dbg = StackFmtBuf::<512>::new();
    core::write!(rmd_dbg, "{:?}", Ripemd160::new()).unwrap();
    assert!(rmd_dbg.as_str().contains("Ripemd160"));

    let mut sha3_dbg = StackFmtBuf::<1024>::new();
    core::write!(sha3_dbg, "{:?}", Sha3_256::new()).unwrap();
    assert!(sha3_dbg.as_str().contains("Sha3_256"));

    let mut simple_dbg = StackFmtBuf::<256>::new();
    core::write!(simple_dbg, "{:?}", SimpleHmac::<Sha3_256>::new(secret)).unwrap();
    assert!(simple_dbg.as_str().contains("SimpleHmac"));
    assert!(simple_dbg.as_str().contains("SHA3-256"));
    assert!(!simple_dbg.as_str().contains("NO_STD_NO_ALLOC_SECRET"));
}

#[test]
#[should_panic(expected = "multiple of 64")]
fn no_std_sha256_from_midstate_rejects_unaligned() {
    let _ = Sha256::from_midstate(SHA_IV, 63);
}

#[test]
#[should_panic(expected = "2^64-1 bit limit")]
fn no_std_sha256_from_midstate_rejects_excess() {
    let _ = Sha256::from_midstate(SHA_IV, (sha256::MAX_INPUT_LEN + 1) & !63);
}

#[test]
#[should_panic(expected = "multiple of 64")]
fn no_std_ripemd160_from_midstate_rejects_unaligned() {
    let _ = Ripemd160::from_midstate(RMD_IV, 1);
}

#[test]
#[should_panic(expected = "2^64-1 bit limit")]
fn no_std_ripemd160_from_midstate_rejects_excess() {
    let _ = Ripemd160::from_midstate(RMD_IV, (ripemd160::MAX_INPUT_LEN + 1) & !63);
}

#[test]
#[should_panic(expected = "maximum length")]
fn no_std_sha256_update_rejects_overflow() {
    let aligned_near_max = sha256::MAX_INPUT_LEN & !63;
    let mut h = Sha256::from_midstate(SHA_IV, aligned_near_max);
    h.update(&[0u8; 64]);
}

#[test]
#[should_panic(expected = "maximum length")]
fn no_std_ripemd160_update_rejects_overflow() {
    let aligned_near_max = ripemd160::MAX_INPUT_LEN & !63;
    let mut h = Ripemd160::from_midstate(RMD_IV, aligned_near_max);
    h.update(&[0u8; 64]);
}

#[test]
#[should_panic(expected = "multiple of 136")]
fn no_std_sha3_256_from_midstate_rejects_unaligned() {
    let _ = Sha3_256::from_midstate([0u64; 25], 135);
}

#[test]
#[should_panic(expected = "overflow")]
fn no_std_sha3_256_update_rejects_overflow() {
    let aligned_near_max = u64::MAX - (u64::MAX % (sha3_256::BLOCK_SIZE as u64));
    let mut h = Sha3_256::from_midstate([0u64; 25], aligned_near_max);
    h.update(&[0u8; sha3_256::BLOCK_SIZE]);
}

#[test]
#[should_panic(expected = "overflow")]
fn no_std_hmac_from_midstate_rejects_overflow() {
    let state = HmacSha3_256::new(b"k").midstate();
    let aligned_near_max = u64::MAX - (u64::MAX % (sha3_256::BLOCK_SIZE as u64));
    let _ = HmacSha3_256::from_midstate(state, aligned_near_max);
}

#[cfg(feature = "amplify_io")]
#[test]
fn no_std_amplify_io_write_integration() {
    use amplify_io::traits::{Read, Write};
    use amplify_io::{Cursor, WriteCounter};

    fn stream_via_write<W: Write>(writer: &mut W, data: &[u8]) {
        let mut cursor = Cursor::new(data);
        let mut buf = [0u8; 17];
        loop {
            let n = cursor.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).unwrap();
        }
        writer.flush().unwrap();
    }

    let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let key = b"no-std-amplify-io-key";

    // Sha256 via amplify_io::traits::Write & WriteCounter
    let mut sha = WriteCounter::with(Sha256::new());
    stream_via_write(&mut sha, payload);
    assert_eq!(sha.count(), payload.len() as u64);
    assert_eq!(sha.into_writer().finalize(), sha256(payload));

    // Ripemd160 via amplify_io::traits::Write (`write`, `write_all`, `flush`) & Read::take
    let mut rmd = Ripemd160::new();
    let mut limited = Cursor::new(b"abcdef").take(3);
    let mut three = [0u8; 3];
    limited.read_exact(&mut three).unwrap();
    assert_eq!(rmd.write(&three[..1]).unwrap(), 1);
    rmd.write_all(&three[1..]).unwrap();
    rmd.flush().unwrap();
    assert_eq!(rmd.finalize(), ripemd160(b"abc"));

    // Sha3_256 via amplify_io::traits::Write (`write`, `write_all`, `flush`)
    let mut sha3 = Sha3_256::new();
    assert_eq!(sha3.write(&payload[..17]).unwrap(), 17);
    sha3.write_all(&payload[17..]).unwrap();
    sha3.flush().unwrap();
    assert_eq!(sha3.finalize(), sha3_256(payload));

    // Hmac<Sha256>, Hmac<Sha3_256>, Hmac<Ripemd160>, and SimpleHmac via amplify_io::traits::Write
    let mut hmac256 = HmacSha256::new(key);
    assert_eq!(hmac256.write(b"alpha-").unwrap(), 6);
    core::write!(hmac256, "beta-{}", 42).unwrap();
    hmac256.flush().unwrap();
    assert_eq!(hmac256.finalize(), hmac_sha256(key, b"alpha-beta-42"));

    let mut hmac3 = HmacSha3_256::new(key);
    assert_eq!(hmac3.write(b"alpha-").unwrap(), 6);
    hmac3.write_all(b"beta-42").unwrap();
    hmac3.flush().unwrap();
    assert_eq!(hmac3.finalize(), hmac_sha3_256(key, b"alpha-beta-42"));

    let mut hmac160 = WriteCounter::with(HmacRipemd160::new(key));
    stream_via_write(&mut hmac160, payload);
    assert_eq!(hmac160.count(), payload.len() as u64);
    assert_eq!(
        hmac160.into_writer().finalize(),
        hmac_ripemd160(key, payload)
    );

    let mut simple3 = SimpleHmac::<Sha3_256>::new(key);
    assert_eq!(simple3.write(b"alpha-").unwrap(), 6);
    simple3.write_all(b"beta-42").unwrap();
    simple3.flush().unwrap();
    assert_eq!(simple3.finalize(), hmac_sha3_256(key, b"alpha-beta-42"));
}
