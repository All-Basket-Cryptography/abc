# Deterministic ECDSA P-256/SHA-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

This [standalone Cargo crate](Cargo.toml) delegates P-256, SHA-256 and
RFC 6979 signing to the locked RustCrypto `p256` 0.14.0 provider.
The [Rust API](src/lib.rs) accepts a 32-byte private scalar,
returns a SEC 1 public point or fixed-width 64-byte `r || s` signature,
and verifies compressed or uncompressed SEC 1 keys. Signing preserves
the RFC 6979 S representative.

## Key and signature formats

Enable the Cargo feature `formats` to import P-256 private keys from PKCS #8
or standalone SEC 1 in PEM and DER. The named curve must be P-256. Standalone
SEC 1 keys must include their curve parameters. The import rejects scalars
outside the group order and public points that disagree with the private
scalar. Use `private_to_pkcs8_der` or `private_to_pkcs8_pem` to export an
unencrypted key for applications that already protect their secret storage.
Private key material returned by these functions lives in zeroizing buffers.

`public_from_spki_der` and `public_from_spki_pem` normalize P-256 public
keys to a 65-byte SEC 1 point. `public_to_spki_der` accepts compressed or
uncompressed public points. `sig_from_der` and `sig_to_der` convert between
canonical DER and the raw `r || s` encoding while preserving the value of
`s`.

Enable `key-generation` to call `generate_private_key()`. It samples a
32-byte scalar uniformly from the P-256 scalar range using [OS entropy](../../../../random/os-rng/impl/rust/README.md).
Entropy failure returns an error.

See [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480) for SPKI,
[RFC 5915](https://www.rfc-editor.org/rfc/rfc5915) for SEC 1 private keys,
[RFC 5958](https://www.rfc-editor.org/rfc/rfc5958) for PKCS #8,
[RFC 3279 §2.2.3](https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3)
for ECDSA signature encoding and [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468)
for PEM.

## Verification

The [specification guide](../../spec/README.md) reproduces vectors,
negative cases and independent OpenSSL verification. Complete API and
provider source refinement, compiled leakage and key erasure remain open.

Run from the repository root with Rust 1.92.0. The offline command uses a Cargo cache populated with the locked dependencies.

```sh
cargo +1.92.0 test --all-features --locked --offline --manifest-path src/crypto/signature/ecdsa-p256-sha256/impl/rust/Cargo.toml
```
