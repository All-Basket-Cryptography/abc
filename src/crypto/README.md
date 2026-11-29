# Cryptographic algorithms

[Source guide](../README.md) · [Language index](../../docs/guides/languages.md)

| Family | Purpose and representative profiles |
| --- | --- |
| [Authenticated encryption](aead/README.md) | Protect confidentiality and integrity with AES-GCM, AES-CCM, ChaCha20-Poly1305, and XChaCha20-Poly1305. |
| [Block and stream ciphers](cipher/README.md) | Study or implement protocol-defined constructions using AES, ChaCha20, and XChaCha20. Protocols that need authenticated messages usually select an AEAD. |
| [Hashes and XOFs](hash/README.md) | Produce fixed- or variable-length outputs with SHA-2, SHA-3, SHAKE, or BLAKE2. Keccak-p[1600,24] is the shared auxiliary permutation. |
| [Message authentication](mac/README.md) | Authenticate messages with HMAC or one-time Poly1305. |
| [Key derivation](kdf/README.md) | Derive subkeys with HKDF or derive from passwords using PBKDF2, scrypt, or Argon2id. |
| [Key agreement and encapsulation](agreement/README.md) | X25519 and ML-KEM-768. |
| [Digital signatures](signature/README.md) | Ed25519, ECDSA P-256/SHA-256, and ML-DSA-65. |

## Find the API or evidence

Start with the algorithm page for its parameters, uses, and references. Follow
`spec/` for specifications and proofs, `impl/` for implementation guides, or
`sdk/` for release and consumption instructions where packages exist. Profiles
that share a provider use a common implementation index, linked from each
algorithm page. [Input contracts](inputs/README.md) · [Provider setup and profile indexes](providers/README.md)

The qualification reports record the vectors, formal claims and measurements
for the source revisions and providers they cover. Use the integration guide
to select a profile or the reproducibility guide to rerun its evidence.
[Integration](../../docs/guides/integration.md) · [Reproducibility](../../docs/guides/reproducibility.md) · [Benchmarks](../../tools/benchmarks/README.md)

## Qualification reports

| Set | Report and implementation index |
| --- | --- |
| Original profiles | [Language and standards matrix](../../docs/plan/multi-language-qualification.md) |
| Extended profiles | [Qualification](../../docs/plan/extended-qualification.md) · [Language APIs](providers/extended/README.md) |
| Additional AES authenticated encryption | [Qualification](../../docs/plan/aes-aead-qualification.md) · [Language APIs](providers/aes-aead/README.md) |
| XChaCha profiles | [Qualification](../../docs/plan/xchacha-qualification.md) · [Language APIs](providers/xchacha/README.md) |
