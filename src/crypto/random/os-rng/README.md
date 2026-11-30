# Operating-system entropy

[Randomness](../README.md) · [Rust SDK](impl/rust/README.md)

Generate random bytes for salts, keys, nonces and opaque tokens using the
operating-system entropy source. Generate recovery or pairing codes from
a distinct ASCII alphabet with rejection sampling. Secret and nonce
formats, code entropy budgets and lifecycle policies belong to callers.
[getrandom 0.3.4](https://docs.rs/getrandom/0.3.4/getrandom/)
