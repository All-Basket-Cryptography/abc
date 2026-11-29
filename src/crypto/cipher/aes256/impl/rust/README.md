# Portable AES-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-aes256` crate](Cargo.toml) exposes [`Aes256::new`,
`encrypt` and `decrypt`](src/lib.rs). Construction expands a 32-byte
key. The two block operations transform a mutable 16-byte array. Use
the enclosing authenticated mode for application messages.

Tests cover known answers and byte substitutions. The
[portable x86-64 source refinement](../../spec/README.md) checks the
complete schedule and both block directions against FIPS 197.
Compiled behavior and other backends have separate evidence requirements.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-aes256
```
