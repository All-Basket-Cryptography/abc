# Rust implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/extended/rust/README.md)

Add the `abc-pbkdf2-hmac-sha512` crate at this path as a Cargo dependency. Import it as `abc_pbkdf2_hmac_sha512`. `derive` accepts password bytes, a salt and an iteration count. The caller selects practical work-factor limits.
