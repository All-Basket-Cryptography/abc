# Qualification and roadmap

[Documentation](../README.md) · [Latest evidence and project status](../status/README.md)

## Profile coverage

ABC documents 167 profiles across 11 programming languages. Each qualification report names the exact parameters, implementation paths, tested platforms, primary references, and scope of proofs and measurements.

| Profiles | Qualification report |
| --- | --- |
| 20 original hash, KDF, cipher, AEAD, signature and key establishment profiles | [Original portfolio](multi-language-qualification.md) |
| 20 additional SHA-2, SHA-3, SHAKE, BLAKE2s, MAC, KDF and AES profiles | [Extended portfolio](extended-qualification.md) |
| 4 additional AES authentication and encryption profiles | [AES-192-GCM and AES-CCM](aes-aead-qualification.md) |
| 2 extended-nonce ChaCha profiles in the candidate portfolio | [XChaCha20 and XChaCha20-Poly1305](xchacha-qualification.md) |
| 20 Keccak- and Ascon-based hash, XOF and MAC profiles | [Sponge portfolio](sponge-qualification.md) |
| 20 key derivation profiles | [SP 800-108, SP 800-56C, X9.63 and TLS 1.3](key-derivation-qualification.md) |
| 20 AES mode profiles | [CBC, CTR, CMAC, SIV, KW, KWP and XTS](aes-modes-qualification.md) |
| 20 cryptographic interoperability profiles | [SHA-1, SM3, RIPEMD-160, Keccak-256, HMAC, OTP and KDF](interop-qualification.md) |
| 20 fixed public-key signature verification profiles | [RSA PKCS #1 v1.5, RSA-PSS and ECDSA](signature-verification-qualification.md) |
| 21 AES feedback, ciphertext-stealing and authentication profiles | [CFB, OFB, CBC-CS and GMAC](aes-mode-extensions-qualification.md) |

## Open research

Priorities include source refinement for BLAKE2b, Argon2id, and X25519, extending refinement beyond Rust, and collecting platform-specific leakage and clean-consumer evidence. [Portfolio verification and open obligations](portfolio-verification.md)

## Project history

- [Original plan and handoff archive](abc/README.md) preserves the initial scope and acceptance criteria in its original language. [Current task status](../status/tasks.json)
- Earlier verification reports cover [sponge and RFC 8439](sponge-and-rfc8439-evidence.md), [AES and curves](aes-curves-and-block-evidence.md), and [remaining original profiles](remaining-profiles-evidence.md).
