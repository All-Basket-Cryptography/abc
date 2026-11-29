# Portable PBKDF2-HMAC-SHA-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-pbkdf2-hmac-sha256` crate](Cargo.toml) exposes
[`derive`](src/lib.rs) with password and salt bytes, a
`NonZeroU32` iteration count and nonempty caller output.
It reuses the prepared ABC HMAC-SHA-256 state. The one-based
counter limits the output to `(2^32 - 1) × 32` bytes. Apply a much
smaller workload limit at the application boundary.

Tests cover RFC vectors and independently checked long passwords.
[Source refinement](../../spec/README.md) connects the actual HMAC
provider, iteration, XOR and output copying on x86-64.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-pbkdf2-hmac-sha256
```
