# Native Rust EIP-191 personal messages

[Cryptography catalog](../../../../crypto/README.md) · [secp256k1 recovery](../../../../crypto/signature/secp256k1-recovery/README.md)

`abc-eip191` checks which Ethereum address signed a `personal_sign` message.
`recover_address` and `verify` hash the exact message bytes under
[EIP-191](https://eips.ethereum.org/EIPS/eip-191) version `0x45` and recover the
signer from `r || s || v` through `abc-secp256k1-recovery`. `checksum_address`
writes the [EIP-55](https://eips.ethereum.org/EIPS/eip-55) mixed-case spelling.

The crate accepts `v` as 0, 1, 27 or 28 and requires `s` in the lower half of
the group order. Message parsing, nonce storage, expiry, replay protection and
contract-wallet (EIP-1271) checks belong to the application. A Sign-In with
Ethereum server should compare the submitted text with the text it issued
before calling `verify`.

This is a `no_std` research SDK. Keccak-256 comes from `sha3` 0.10.9 and curve
arithmetic from `k256` 0.14.0.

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
