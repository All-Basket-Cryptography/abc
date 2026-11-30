# secp256k1 public-key recovery

[Signatures](../README.md) · [Rust SDK](impl/rust)

Recover an uncompressed, 65-byte SEC 1 point from a 32-byte digest, a
64-byte big-endian `r || s` signature, and a recovery ID from 0 to 3.
Bit 0 gives the ephemeral point's y parity. Bit 1 selects `r + n`
for its x coordinate, where `n` is the secp256k1 group order.

The Rust SDK uses pinned RustCrypto k256. It handles a high-S signature
by normalizing S and flipping the y parity before recovery, preserving
the recovered point. Callers supply the digest and convert their wire
format into the stated inputs. Compare the result to a trusted public
key to authenticate a signer.

[SEC 1 §4.1.6](https://www.secg.org/sec1-v2.pdf) · [RustCrypto recovery fixture](https://github.com/RustCrypto/elliptic-curves/blob/k256/v0.13.4/k256/src/ecdsa.rs)

```sh
cargo +1.92.0 test --locked --manifest-path src/crypto/signature/secp256k1-recovery/impl/rust/Cargo.toml
```
