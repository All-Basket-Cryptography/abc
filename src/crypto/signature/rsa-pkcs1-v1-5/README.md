# RSA PKCS #1 v1.5 verification

The Rust interoperability SDK verifies RSASSA-PKCS1-v1_5 signatures over
messages using SHA-256, SHA-384 or SHA-512. It accepts canonical unsigned
big-endian public integers with modulus bit lengths from 2048 through 4096
and exponent 65537. Signatures are fixed to the modulus byte length. Supply
the exact signed message bytes and the separately selected digest algorithm.

The SDK delegates public-key verification to the existing ring provider.
OpenSSL-backed PyCA fixtures exercise all three digests with 2048-, 2050- and
4096-bit moduli. The 2050-bit case checks a modulus whose bit length is
not a multiple of eight.

[Rust SDK](impl/rust/src/lib.rs) · [RFC 8017 §8.2](https://www.rfc-editor.org/rfc/rfc8017#section-8.2)

```sh
cargo +1.92.0 test --locked --manifest-path src/crypto/signature/rsa-pkcs1-v1-5/impl/rust/Cargo.toml
```
