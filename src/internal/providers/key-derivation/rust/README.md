# Rust key derivation profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

Pass a separate caller-owned output buffer with the requested number of bytes.
The fixed-info and shared-info inputs are opaque. Assemble any required output
length encoding and application context according to the containing protocol.
The TLS entry points implement HKDF-Expand-Label and accept a hash-length
secret already obtained from the TLS key schedule. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)

Choose the profile's `impl/rust` directory as a Cargo path dependency. For
example, `abc-onestep-sha256` exposes `abc_onestep_sha256::derive`. The
profile crates are `no_std` and use the pinned RustCrypto SHA/HMAC crates
and the [Rust KMAC backend](../../sponge/rust/README.md).

Run from the repository root with Rust 1.92.0 and the locked dependencies in
the Cargo cache.

```sh
cargo +1.92.0 run --release --locked --offline --manifest-path src/internal/providers/key-derivation/rust/Cargo.toml -p abc-key-derivation-vectors --bin abc-key-derivation-kat -- src/internal/providers/key-derivation/vectors.txt
cargo +1.92.0 run --release --locked --offline --manifest-path src/internal/providers/key-derivation/rust/Cargo.toml -p abc-key-derivation-vectors --bin abc-key-derivation-kat -- --benchmark
```
