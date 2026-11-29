# Portable BLAKE2b in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-blake2b` crate](Cargo.toml) implements unkeyed sequential
BLAKE2b. Choose a size from 1 through 64 bytes with
[`Blake2b::new`](src/lib.rs), then call `update` and `finalize` into
an equal-length buffer. Finalization takes a snapshot of the stream.
The one-shot `digest` infers its output size from the destination.

Tests cover the RFC example, final blocks, two-chunk splits and
snapshot errors. Lean checks the [final-block buffer model](../../spec/Blake2bBuffer.lean).
The complete portable compression and streaming source refinement remains open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-blake2b
```
