# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/xchacha/rust/README.md)

Add the `abc-xchacha20` crate at this path as a Cargo dependency. Import it as `abc_xchacha20`. `xor` applies the unauthenticated stream at a specified 32-bit counter. Use a fresh nonce for each message under one key.
