# Portable X25519 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-x25519` crate](Cargo.toml) implements the RFC 7748
Montgomery ladder with five radix-`2^51` limbs. Its
[`public_key` and `shared_secret`](src/lib.rs) accept fixed 32-byte
inputs. The agreement operation returns `InvalidPeer` for all-zero
results. The surrounding protocol supplies fresh private material,
peer authentication, and transcript-bound key derivation.

Rust tests cover RFC agreement and ladder iterations, coordinate aliases
and low-order rejection. The [Lean models](../../spec/README.md) prove
field and carry properties and the inversion exponent. Exact arithmetic
and ladder source refinement remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-x25519
```
