# Deterministic ECDSA P-256/SHA-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

This [standalone Cargo crate](Cargo.toml) delegates P-256, SHA-256 and
RFC 6979 signing to the locked RustCrypto `p256` 0.14.0 provider.
The [Rust API](src/lib.rs) accepts a 32-byte private scalar,
returns a SEC 1 public point or fixed-width 64-byte `r || s` signature,
and verifies compressed or uncompressed SEC 1 keys. Signing preserves
the RFC 6979 S representative.

The [specification guide](../../spec/README.md) reproduces vectors,
negative cases and independent OpenSSL verification. Complete API and
provider source refinement, compiled leakage and key erasure remain open.

Run from the repository root with Rust 1.92.0. The offline command uses a Cargo cache populated with the locked dependencies.

```sh
cargo +1.92.0 test --locked --offline --manifest-path src/crypto/signature/ecdsa-p256-sha256/impl/rust/Cargo.toml
```
