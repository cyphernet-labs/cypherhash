# cypherhash

Pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency cryptographic hash and HMAC implementations (`Sha256`, `Ripemd160`, `HmacSha256`, `HmacRipemd160`).

## Benchmarks

Run the benchmark suites against the `[dev-dependencies]` crates (`sha2`, `sha256`, `ripemd`, `hmac`):

```sh
cargo bench
```

You can also run individual suites or pass `--quick` / filter arguments:

```sh
cargo bench --bench hashes -- --quick
cargo bench --bench hmacs -- --quick
```

## How `cypherhash` Stands Against Alternatives

Measured on `aarch64/macOS` against `sha2` `0.11`, `sha256` `1.6`, `ripemd` `0.2`, and `hmac` `0.13`:

### Performance Comparison (`aarch64/macOS`)

#### 1. RIPEMD-160 & HMAC-RIPEMD-160 (`cypherhash` is faster)

- **RIPEMD-160** (`hashes` bench): `cypherhash::Ripemd160` / `ripemd160` is consistently **~1.6–1.8× faster** than `ripemd::Ripemd160` across 0 B–1 MiB payloads, streaming, `finalize_reset`, and raw block compression.
- **HMAC-RIPEMD-160** (`hmacs` bench):
  - vs `hmac::Hmac<Ripemd160>`: **1.72× faster** (geomean across 6 cases; 1.63×–1.80×).
  - vs `hmac::HmacReset<Ripemd160>`: **1.72× faster** (geomean across 5 cases; 1.67×–1.83×).
  - vs `hmac::SimpleHmac<Ripemd160>` / `SimpleHmacReset`: **1.44×** / **1.61× faster** (geomean).
  - **PBKDF2-HMAC-RIPEMD-160 (1000 iterations)**: `216.62 µs` (`cypherhash`) vs `368.69 µs` (`hmac::HmacReset`) — **1.70× faster**.

#### 2. SHA-256 & HMAC-SHA-256 (Hardware Intrinsics vs Pure Safe Rust)

- **Default `sha2` (ARM64 SHA-256 intrinsics enabled)**:
  - **SHA-256**: `sha2::Sha256` is **~5.1–5.4× faster** than `cypherhash::Sha256` (e.g., 0 B: `30.41 ns` vs `142.26 ns`; Bitcoin `SHA-256d` 80 B header: **4.78× faster**).
  - **HMAC-SHA-256**: `hmac::Hmac<Sha256>` is **5.52× faster** (geomean), `hmac::HmacReset<Sha256>` is **4.96× faster**, `hmac::SimpleHmac<Sha256>` is **6.14× faster**.
  - **HKDF-SHA-256 / PBKDF2-HMAC-SHA-256**: `hmac` + `sha2` is **4.55×** / **4.08× faster** (`71.41 µs` vs `cypherhash` on 1000-iter PBKDF2).
- **Software-only `sha2` (`RUSTFLAGS='--cfg sha2_backend="soft"'`)**:
  - `cypherhash` is **roughly tied (~1.00x–1.04x)** with `sha2` and `sha256` on 1 KiB and 64 KiB payloads.
- **vs `sha256` crate (`sha256::digest`)**:
  - `sha256::digest` returns a heap-allocated hex `String` (including hex encoding), so `cypherhash::sha256` is **~1.89× faster** on small inputs (`142.26 ns` vs `268.87 ns` at 0 B) and avoids heap allocation.

### Architecture, Security & Ergonomics

| Dimension | `cypherhash` | `sha2` / `ripemd` / `hmac` (RustCrypto) | `sha256` |
|---|---|---|---|
| **Safety** | `#![forbid(unsafe_code)]` | Uses `unsafe` for SIMD/CPU intrinsics (`cpufeatures`) | Pure Rust (wraps `sha2`/hex) |
| **Dependencies** | **0** (default) | `digest`, `cpufeatures`, `block-buffer`, `typenum`, `crypto-common`, etc. | `sha2`, `hex`, `bytes`, etc. |
| **`no_std` / `no-alloc`** | Default (`[u8; N]` stack arrays) | `no_std` (`GenericArray` / `Array`) | Requires `alloc` (`String` return) |
| **`const fn` evaluation** | `sha256(b"...")`, `ripemd160(b"...")`, `Sha256::new()`, `update()`, `finalize()` | Not `const` | Not `const` |
| **Midstate & Bitcoin** | Native `midstate()` / `from_midstate()` | Not exposed on `Digest` | Not exposed |
| **HMAC Design** | Precomputed `(ipad_state, opad_state)` midstates, zero raw key bytes retained, `ct_eq` with `black_box` barriers, `verify_truncated` | `Hmac` / `HmacReset` / `SimpleHmac` over `digest::Mac` + `subtle` | N/A |

### Choosing Between Them

- **Choose `cypherhash`** when you want **zero dependencies**, **`#![forbid(unsafe_code)]`**, **compile-time `const` hashing**, **clean `[u8; N]` / `midstate` APIs**, or **maximum pure-Rust RIPEMD-160 / HMAC-RIPEMD-160 throughput** (e.g., Bitcoin `HASH160`, embedded/`no_std` targets, or audit-sensitive codebases).
- **Choose `sha2` + `hmac`** when **raw SHA-256 / HMAC-SHA-256 throughput on hardware with SHA extensions** (ARM64/x86_64) is the top priority and `unsafe` CPU intrinsics + the RustCrypto trait ecosystem are acceptable.
