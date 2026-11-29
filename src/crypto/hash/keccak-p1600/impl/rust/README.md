# Portable Keccak-p[1600, 24] in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-keccak-p1600` crate](Cargo.toml) permutes 25 `u64` lanes
held in `x + 5y` order. [`absorb_rate_block`](src/lib.rs) XORs
one 136-byte block as little-endian lanes and applies the permutation.
SHA3-256 and SHAKE256 provide the separate sponge suffix, finalization
and output interfaces.

The leaf's build gate checks the standalone crate. The
[source proof guide](../../spec/README.md) documents the extracted
round and absorb operations and their use by the byte APIs.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 check --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-keccak-p1600
```
