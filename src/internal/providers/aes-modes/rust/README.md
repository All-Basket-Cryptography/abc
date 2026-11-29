# Rust AES modes provider

[Profile and SDK index](../README.md)

Rust 1.92 uses the pinned RustCrypto AES implementation. The common
`no_std` provider uses `alloc` to return owned results, rejects failed
authentication before returning plaintext or key material, and opts into
provider key-schedule erasure. Use the profile's crate from its own directory.

```sh
python -B -m tools.compatibility.portfolio.aes_modes --languages rust --output .abc/aes-modes-rust --bench
```
