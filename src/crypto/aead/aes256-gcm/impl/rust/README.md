# Portable AES-256-GCM in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [portable `abc-aes256-gcm` crate](Cargo.toml) uses the ABC
AES-256 primitive. [`seal_in_place` and `open_in_place`](src/lib.rs)
take a 32-byte key, 12-byte nonce and AAD. Seal mutates the payload
and returns a detached 16-byte tag. Open checks the full tag before
writing plaintext and preserves the ciphertext on a rejected tag.
Supply distinct encryption nonces per key.

Release evidence covers the NIST partial-block example and tag
rejection. The [x86-64 source proof](../../spec/README.md) connects
CTR and GHASH to the actual AES provider. The separate
[accelerated Rust crate](accelerated/README.md) documents a different
provider and evidence boundary.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-aes256-gcm
```
