# EIP-191 personal messages

[Cryptographic utilities](../README.md) · [Rust SDK](impl/rust/README.md)

`abc-eip191` checks which Ethereum address signed a `personal_sign` message.
It hashes the exact message bytes under EIP-191 version `0x45` (`E`),
recovers the signer from `r || s || v` through the
[secp256k1 recovery SDK](../../crypto/signature/secp256k1-recovery/README.md),
and writes addresses in the EIP-55 mixed-case spelling.
[EIP-191, version `0x45`](https://eips.ethereum.org/EIPS/eip-191) · [EIP-55](https://eips.ethereum.org/EIPS/eip-55)

The verifier accepts `v` as 0, 1, 27 or 28 and requires `s` in the lower
half of the group order, the bound EIP-2 applies to transaction signatures.
[EIP-2](https://eips.ethereum.org/EIPS/eip-2) · [SEC 1 §4.1.6](https://www.secg.org/sec1-v2.pdf)

Message parsing, nonce storage, expiry, replay protection and
contract-wallet (EIP-1271) checks belong to the calling protocol. A Sign-In
with Ethereum server compares the submitted text with the text it issued
before calling `verify`.
