# Portable SHA-512 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-sha512` crate](Cargo.toml) provides [`Sha512::new`,
`update`, `finalize` and `digest`](src/lib.rs). Streaming finalization
consumes the context and returns 64 bytes. An update exceeding the
byte-oriented FIPS 180-4 length bound returns `MessageTooLong` with
the existing context preserved.

Tests cover known answers, split input and length rejection.
The [x86-64 source replay](../../spec/README.md) checks compression,
padding, streaming and one-shot bytes under the declared source
translation and library contracts.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-sha512
```
