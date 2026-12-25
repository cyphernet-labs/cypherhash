//! Integration tests for `Sha3_256`, `SimpleHmac`, `zeroize_bytes`, and the extended `Digest`
//! marker/keyed/HMAC traits moved from `cyphernet.rs`.

use cypherhash::hmac::{
    Hmac, HmacSha3_256, SimpleHmac, hmac, hmac_sha3_256, verify_hmac_sha3_256,
    verify_hmac_sha3_256_truncated,
};
use cypherhash::sha3_256::{BLOCK_SIZE, DIGEST_SIZE, Sha3_256, sha3_256};
use cypherhash::{
    Digest, Digest20, Digest32, Digest64, HmacDigest, KeyedDigest, MidstateDigest, Ripemd160,
    Sha256, zeroize_bytes,
};

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

#[test]
fn nist_fips202_sha3_256_vectors_and_const_eval() {
    const EMPTY: [u8; 32] = sha3_256(b"");
    const ABC: [u8; 32] = Sha3_256::digest(b"abc");

    assert_eq!(Sha3_256::NAME, "SHA3-256");
    assert_eq!(BLOCK_SIZE, 136);
    assert_eq!(DIGEST_SIZE, 32);
    assert_eq!(
        to_hex(&EMPTY),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        to_hex(&ABC),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        to_hex(&sha3_256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
    );
    assert_eq!(
        to_hex(&sha3_256(&[0xa3u8; 200])),
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
    );
    // Exact 135-byte (RATE - 1, single-byte pad 0x86) and 136-byte (exact RATE) boundaries.
    assert_eq!(
        to_hex(&sha3_256(&[b'a'; 135])),
        "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9"
    );
    assert_eq!(
        to_hex(&sha3_256(&[b'a'; 136])),
        "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1"
    );
}

#[test]
fn sha3_256_streaming_midstate_reset_and_hmac() {
    let payload: Vec<u8> = (0..520)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        .collect();
    let expected = sha3_256(&payload);

    assert_eq!(<Sha3_256 as Digest>::digest(&payload), expected);
    assert_eq!(
        Sha3_256::digest_concat([&payload[..17], &payload[17..136], &payload[136..]]),
        expected
    );

    let mut reusable = Sha3_256::new();
    for step in [1usize, 2, 7, 64, 135, 136, 137, 257] {
        for chunk in payload.chunks(step) {
            reusable.update(chunk);
        }
        assert_eq!(reusable.bytes_hashed(), payload.len() as u64);
        assert_eq!(reusable.finalize_reset(), expected);
        assert_eq!(reusable, Sha3_256::new());
        assert_eq!(reusable.bytes_hashed(), 0);
    }

    for blocks in 0..=(payload.len() / BLOCK_SIZE) {
        let prefix_len = blocks * BLOCK_SIZE;
        let prefix = Sha3_256::new().chain_update(&payload[..prefix_len]);
        let resumed = Sha3_256::from_midstate(prefix.midstate(), prefix_len as u64)
            .chain_update(&payload[prefix_len..]);
        assert_eq!(resumed.finalize(), expected);
    }

    // 136-byte block size works on stack with both `Hmac` and `SimpleHmac` across short & long keys.
    let short_key = [0x11u8; 32];
    let long_key = [0x22u8; 200];
    let tag_short = hmac_sha3_256(&short_key, b"msg");
    assert_eq!(tag_short, hmac::<Sha3_256>(&short_key, b"msg"));
    assert_eq!(tag_short, SimpleHmac::<Sha3_256>::mac(short_key, b"msg"));
    assert!(verify_hmac_sha3_256(&short_key, b"msg", &tag_short));
    assert!(verify_hmac_sha3_256_truncated(
        &short_key,
        b"msg",
        &tag_short[..16]
    ));
    assert!(!verify_hmac_sha3_256_truncated(&short_key, b"msg", &[]));

    let tag_long = HmacSha3_256::mac_concat(long_key, [&b"m"[..], &b"sg"[..]]);
    let tag_prehashed = HmacSha3_256::mac(sha3_256(&long_key), b"msg");
    assert_ne!(tag_short, tag_long);
    assert_eq!(tag_long, tag_prehashed);
    assert_eq!(tag_long, SimpleHmac::<Sha3_256>::mac(long_key, b"msg"));
}

#[derive(Clone, Default)]
struct NonMidstateDigest {
    buf: Vec<u8>,
}

impl Digest for NonMidstateDigest {
    const NAME: &'static str = "NonMidstate-64";
    type Output = [u8; 64];
    type Block = [u8; 128];

    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn update(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn finalize(self) -> Self::Output {
        let mut out = [0u8; 64];
        for (i, b) in self.buf.iter().enumerate() {
            out[i % 64] ^= b.rotate_left((i % 8) as u32);
        }
        out
    }
}

impl Digest64 for NonMidstateDigest {}

impl KeyedDigest for NonMidstateDigest {
    type Key = [u8; 16];

    fn with_key(key: Self::Key) -> Self {
        Self { buf: key.to_vec() }
    }
}

#[test]
fn marker_keyed_hmac_traits_simple_hmac_and_zeroize() {
    fn accept_d20<D: Digest20>(data: &[u8]) -> [u8; 20] {
        D::digest(data)
    }
    fn accept_d32<D: Digest32>(data: &[u8]) -> [u8; 32] {
        D::digest(data)
    }
    fn accept_d64<D: Digest64>(data: &[u8]) -> [u8; 64] {
        D::digest(data)
    }

    assert_eq!(accept_d20::<Ripemd160>(b"abc").len(), 20);
    assert_eq!(accept_d32::<Sha256>(b"abc").len(), 32);
    assert_eq!(accept_d32::<Sha3_256>(b"abc").len(), 32);
    assert_eq!(accept_d64::<NonMidstateDigest>(b"abc").len(), 64);

    assert!(Sha256::output_from_slice(&[0u8; 31]).is_none());
    assert!(Sha256::output_from_slice(&[0u8; 33]).is_none());
    assert_eq!(Sha256::output_from_slice(&[0x77u8; 32]), Some([0x77u8; 32]));

    let mut keyed = NonMidstateDigest::with_key([0x55; 16]);
    keyed.update(b"msg");
    assert_ne!(keyed.finalize(), NonMidstateDigest::digest(b"msg"));

    let empty_hmac = <SimpleHmac<NonMidstateDigest> as Digest>::digest(b"payload");
    let via_trait = <SimpleHmac<NonMidstateDigest> as HmacDigest<NonMidstateDigest>>::with_key([]);
    let dbg = format!("{via_trait:?}");
    assert!(dbg.contains("NonMidstate-64") && !dbg.contains("iengine"));
    assert_eq!(via_trait.chain_update(b"payload").finalize(), empty_hmac);

    let expected = SimpleHmac::<Sha256>::mac(b"secret", b"payload");
    let mac = SimpleHmac::<Sha256>::new(b"secret").chain_update(b"payload");
    assert!(mac.clone().verify(&expected));
    assert!(mac.clone().verify_slice(&expected));
    assert!(!mac.clone().verify_slice(&expected[..16]));
    assert!(mac.clone().verify_truncated(&expected[..16]));
    assert!(!mac.clone().verify_truncated(&[]));
    assert!(!mac.verify_truncated(&[0u8; 33]));

    // MidstateDigest round-trip on Hmac<Sha256>.
    let prefix_mac = Hmac::<Sha256>::new(b"secret").chain_update(&[0xabu8; 64]);
    let resumed_mac = Hmac::<Sha256>::from_midstate(prefix_mac.midstate(), prefix_mac.bytes_hashed())
        .chain_update(b"tail");
    let full_mac = Hmac::<Sha256>::new(b"secret")
        .chain_update(&[0xabu8; 64])
        .chain_update(b"tail");
    assert_eq!(resumed_mac.finalize(), full_mac.finalize());

    let mut secret = [0xAAu8; 32];
    zeroize_bytes(&mut secret);
    assert_eq!(secret, [0u8; 32]);
}

#[test]
fn sha3_256_default_runtime_digest_reset_and_trait_methods() {
    let payload = b"cypherhash-sha3-256-runtime-trait-coverage-payload";
    let expected = sha3_256(payload);

    assert_eq!(Sha3_256::digest(payload), expected);
    assert_eq!(<Sha3_256 as Default>::default().chain_update(payload).finalize(), expected);

    let mut hasher = Sha3_256::default();
    hasher.update(b"discarded-prefix");
    assert_eq!(<Sha3_256 as MidstateDigest>::bytes_hashed(&hasher), 16);
    hasher.reset();
    assert_eq!(<Sha3_256 as MidstateDigest>::bytes_hashed(&hasher), 0);

    let mut via_trait = <Sha3_256 as Digest>::chain_update(hasher, payload);
    assert_eq!(<Sha3_256 as Digest>::finalize_reset(&mut via_trait), expected);
    assert_eq!(via_trait, Sha3_256::new());
}

#[test]
#[should_panic(expected = "multiple of 136")]
fn sha3_256_from_midstate_rejects_unaligned() {
    let _ = Sha3_256::from_midstate([0u64; 25], 135);
}

#[test]
#[should_panic(expected = "overflow")]
fn sha3_256_update_rejects_byte_counter_overflow() {
    let aligned_near_max = u64::MAX - (u64::MAX % (BLOCK_SIZE as u64));
    let mut h = Sha3_256::from_midstate([0u64; 25], aligned_near_max);
    h.update(&[0u8; BLOCK_SIZE]);
}

#[cfg(feature = "std")]
#[test]
fn std_io_write_integration() {
    use std::io::Write;

    let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let key = b"std-io-write-sha3-key";

    let mut hasher = Sha3_256::new();
    assert_eq!(hasher.write(&payload[..17]).unwrap(), 17);
    hasher.write_all(&payload[17..]).unwrap();
    hasher.flush().unwrap();
    assert_eq!(hasher.finalize(), sha3_256(payload));

    let mut mac = HmacSha3_256::new(key);
    assert_eq!(mac.write(&payload[..19]).unwrap(), 19);
    mac.write_all(&payload[19..]).unwrap();
    mac.flush().unwrap();
    assert_eq!(mac.finalize(), hmac_sha3_256(key, payload));

    let mut simple = SimpleHmac::<Sha3_256>::new(key);
    assert_eq!(simple.write(&payload[..23]).unwrap(), 23);
    simple.write_all(&payload[23..]).unwrap();
    simple.flush().unwrap();
    assert_eq!(simple.finalize(), hmac_sha3_256(key, payload));
}

#[cfg(all(feature = "std", feature = "amplify_io"))]
#[test]
fn std_and_amplify_io_write_coexist() {
    use amplify_io::traits::Write as AmpWrite;
    use std::io::Write as StdWrite;

    let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let key = b"coexist-sha3-key";

    let mut hasher = Sha3_256::new();
    assert_eq!(StdWrite::write(&mut hasher, &payload[..10]).unwrap(), 10);
    assert_eq!(AmpWrite::write(&mut hasher, &payload[10..25]).unwrap(), 15);
    AmpWrite::write_all(&mut hasher, &payload[25..]).unwrap();
    AmpWrite::flush(&mut hasher).unwrap();
    assert_eq!(hasher.finalize(), sha3_256(payload));

    let mut mac = HmacSha3_256::new(key);
    StdWrite::write_all(&mut mac, &payload[..20]).unwrap();
    assert_eq!(AmpWrite::write(&mut mac, &payload[20..40]).unwrap(), 20);
    AmpWrite::write_all(&mut mac, &payload[40..]).unwrap();
    AmpWrite::flush(&mut mac).unwrap();
    assert_eq!(mac.finalize(), hmac_sha3_256(key, payload));

    let mut simple = SimpleHmac::<Sha3_256>::new(key);
    StdWrite::write_all(&mut simple, &payload[..15]).unwrap();
    assert_eq!(AmpWrite::write(&mut simple, &payload[15..30]).unwrap(), 15);
    AmpWrite::write_all(&mut simple, &payload[30..]).unwrap();
    AmpWrite::flush(&mut simple).unwrap();
    assert_eq!(simple.finalize(), hmac_sha3_256(key, payload));
}
