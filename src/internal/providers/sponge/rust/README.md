# Rust sponge profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

Select an algorithm's `impl/rust` directory as a Cargo path dependency. For
example, the cSHAKE128 package is `abc-cshake128` and its crate is
`abc_cshake128`. Each crate is `no_std` and uses caller-provided output
storage, except Ascon-Hash256, which returns a fixed `[u8; 32]` value.
The shared backend reuses the portable
[Keccak core](../../../../crypto/hash/keccak-p1600/impl/rust/README.md).

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 run --release --locked --offline --manifest-path src/internal/providers/sponge/rust/Cargo.toml -p abc-sponge-vectors --bin abc-sponge-kat -- src/internal/providers/sponge/vectors.txt
cargo +1.92.0 run --release --locked --offline --manifest-path src/internal/providers/sponge/rust/Cargo.toml -p abc-sponge-vectors --bin abc-sponge-kat -- --benchmark
```
