# Portable scrypt in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-scrypt` crate](Cargo.toml) exposes [`Parameters::new`,
`workspace_size` and `derive`](src/lib.rs). Select the RFC 7914
`N`, `r` and `p` parameters and supply a mutable workspace and
output. The workspace can retain password-derived material. Enforce
application work limits and manage its lifetime and clearing.

Tests exercise RFC outputs and early rejection. The [x86-64 source
proof](../../spec/README.md) checks the layout, ROMix and two concrete
PBKDF2 invocations for admitted inputs. Compiled side channels and
workspace erasure require separate evidence.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-scrypt
```
