# Rust EIP-191 SDK

[EIP-191 verification](../../README.md) · [Build setup](../../../../../tools/build/README.md)

`message_digest` hashes a personal message, `recover_address` returns the
signing address, `verify` compares it with an expected address, and
`checksum_address` writes the EIP-55 spelling. The SDK is `no_std`. It uses
RustCrypto `sha3` 0.10.9 for Keccak-256 and `k256` 0.14.0 through
`abc-secp256k1-recovery` for curve arithmetic.

```rust
use abc_eip191::{Error, verify};

fn check(address: &[u8; 20], issued: &[u8], signature: &[u8; 65]) -> Result<(), Error> {
    verify(address, issued, signature)
}
```

## Reproduction

```sh
cargo +1.92.0 test --release --locked \
  --manifest-path src/support/eip191/impl/rust/Cargo.toml
```

The tests compare the digest, address and signature with values computed by a
separate pure-Python Keccak-256 and secp256k1 implementation, check the
rejected encodings, and check addresses published in EIP-55. They passed on
Linux x86_64 with Rust 1.92.0. Source refinement and target leakage have no
separate evidence yet.
