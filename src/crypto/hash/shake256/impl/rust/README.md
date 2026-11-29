# Portable SHAKE256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-shake256` crate](Cargo.toml) provides [`Shake256::update`,
`finalize` and `Reader::read`](src/lib.rs). Read any caller-selected
number of bytes, in one output buffer or successive reads from the
same cursor. The one-shot `xof` fills the chosen destination length.

Tests cover known output, block-rate boundaries and late reads.
The [source evidence](../../spec/README.md) checks the Rust byte
absorption, finalization, reading and one-shot output against FIPS 202
within the modeled x86-64 and standard-library scope.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-shake256
```
