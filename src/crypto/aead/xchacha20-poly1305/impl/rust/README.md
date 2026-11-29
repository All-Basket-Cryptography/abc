# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/xchacha/rust/README.md)

Add the `abc-xchacha20-poly1305` crate at this path as a Cargo dependency. Import it as `abc_xchacha20_poly1305`. `seal` returns combined ciphertext and tag. `open` authenticates the packet before returning plaintext. Use a distinct nonce under each key.
