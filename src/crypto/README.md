# Cryptographic algorithms

[Source guide](../README.md) · [Language index](../../docs/guides/languages.md)

| Family | Purpose and representative profiles |
| --- | --- |
| [Authenticated encryption](aead/README.md) | Protect confidentiality and integrity with AES-GCM, AES-CCM, AES-SIV, ChaCha20-Poly1305, and XChaCha20-Poly1305. |
| [Block and stream ciphers](cipher/README.md) | Study AES CBC, CTR, KW, KWP and XTS alongside AES, ChaCha20 and XChaCha20 primitives. Protocols that need authenticated messages usually select an AEAD. |
| [Hashes and XOFs](hash/README.md) | Produce fixed or variable-length digests with SHA-2, SHA-3, SHAKE, BLAKE2, cSHAKE, TupleHash, ParallelHash, TurboSHAKE, KangarooTwelve, or Ascon. |
| [Message authentication](mac/README.md) | Authenticate messages with AES-CMAC, HMAC, KMAC, or one-time Poly1305. |
| [One-time passwords](otp/README.md) | Generate interoperable HOTP and TOTP codes from an event counter or Unix time. |
| [Key derivation](kdf/README.md) | Derive protocol keys with HKDF, KBKDF, One-Step, X9.63, or TLS Expand-Label. Derive from passwords with PBKDF2, scrypt, or Argon2id. |
| [Key agreement and encapsulation](agreement/README.md) | X25519 and ML-KEM-768. |
| [Digital signatures](signature/README.md) | Ed25519, ML-DSA-65, ECDSA and public-only RSA PKCS #1 v1.5 and RSA-PSS profiles. |

## Find the API or evidence

Start with the algorithm page for its parameters, uses, and literature. Follow
`impl/` to the language entry points and their build and test guides. Where
available, `spec/` contains specifications and proofs and `sdk/` contains package
release and consumption instructions. Some entry points delegate cryptographic
operations to a shared core or a platform provider.
[Shared implementation details](../internal/README.md)

The qualification reports record the vectors, formal claims and measurements
for the source revisions and providers they cover. Use the integration guide
to select a profile or the reproducibility guide to rerun its evidence.
[Integration](../../docs/guides/integration.md) · [Reproducibility](../../docs/guides/reproducibility.md) · [Benchmarks](../../tools/benchmarks/README.md)

## Qualification reports

| Set | Qualification report |
| --- | --- |
| Original profiles | [Language and standards matrix](../../docs/plan/multi-language-qualification.md) |
| Extended profiles | [Qualification](../../docs/plan/extended-qualification.md) |
| Additional AES authenticated encryption | [Qualification](../../docs/plan/aes-aead-qualification.md) |
| XChaCha profiles | [Qualification](../../docs/plan/xchacha-qualification.md) |
| Sponge profiles | [cSHAKE, KMAC, TupleHash, ParallelHash, TurboSHAKE, KangarooTwelve and Ascon](../../docs/plan/sponge-qualification.md) |
| Key derivation profiles | [SP 800-108, SP 800-56C, X9.63 and TLS 1.3](../../docs/plan/key-derivation-qualification.md) |
| AES mode profiles | [CBC, CTR, CMAC, SIV, KW, KWP and XTS](../../docs/plan/aes-modes-qualification.md) |
| Interoperability profiles | [Hash, HMAC, OTP and KDF profiles](../../docs/plan/interop-qualification.md) |
| Signature verification profiles | [RSA PKCS #1 v1.5, RSA-PSS and ECDSA](../../docs/plan/signature-verification-qualification.md) |
| Additional AES mode profiles | [CFB8, CFB128, OFB, CBC-CS1/2/3 and GMAC](../../docs/plan/aes-mode-extensions-qualification.md) |
