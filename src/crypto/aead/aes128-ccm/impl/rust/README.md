# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/aes-aead/rust/README.md)

Add the `abc-aes128-ccm` crate at this path as a Cargo dependency. Import it as `abc_aes128_ccm`. `seal` appends the full tag to ciphertext. `open` returns plaintext after authenticating the packet. Use a unique nonce under each key.
