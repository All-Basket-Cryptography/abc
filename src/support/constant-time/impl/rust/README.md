# Rust constant-time equality

[`abc-ct-eq` manifest](Cargo.toml) · [Support overview](../../README.md)

`ct_eq(left, right)` uses subtle 2.6.1 for equality. Equal-length
inputs are scanned without a content-dependent early exit. Input
length and the boolean result are public. Target-level leakage
assurance remains an open verification obligation.
[subtle 2.6.1](https://docs.rs/subtle/2.6.1/subtle/trait.ConstantTimeEq.html)
