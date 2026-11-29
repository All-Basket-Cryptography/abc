# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/aes-aead/rust/README.md)

Add the `abc-aes192-gcm` crate at this path as a Cargo dependency. Import it as `abc_aes192_gcm`. `seal` appends the full tag to ciphertext. `open` returns plaintext after authenticating the packet. Use a unique nonce under each key.
