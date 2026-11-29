# Portable ChaCha20-Poly1305 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-chacha20-poly1305` crate](Cargo.toml) combines ABC ChaCha20 and
incremental Poly1305. The `seal_in_place` and `open_in_place` functions
operate on a mutable payload with a 32-byte key, 12-byte nonce, AAD and a
detached 16-byte tag. Open verifies the tag before writing plaintext.
Allocate unique encryption nonces per key. [Rust API](src/lib.rs)

Tests cover the RFC AEAD vector and each changed byte of an invalid
tag. [Source composition](../../spec/README.md) connects the actual
x86-64 stream and MAC providers to the public API and proves ciphertext
preservation after rejection. Compiled leakage and erasure remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-chacha20-poly1305
```
