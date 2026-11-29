# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/extended/rust/README.md)

Add the `abc-aes128-gcm` crate at this path as a Cargo dependency. Import it as `abc_aes128_gcm`. `seal_in_place` and `open_in_place` use a detached 16-byte tag. Use a unique nonce under each key.
