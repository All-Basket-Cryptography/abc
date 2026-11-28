# Formal and repository verification

[Tools](../README.md) · [Research replay](../../docs/guides/reproducibility.md) · [Trust policy](../../docs/security/trust-and-source-policy.md)

| Replay | What is checked |
| --- | --- |
| [Toolchain probe](probe/README.md) | Isolated arithmetic example for pinned extraction, Lean and native fuzz tooling. |
| [SHA-256 core](../../src/crypto/hash/sha256/impl/rust/formal/README.md) · [HMAC and HKDF](hmac-hkdf/README.md) | Source-derived contracts and composed Rust results at the recorded entry points. |
| [SHA-512](sha512/README.md) · [Keccak/SHA3/SHAKE](keccak/README.md) | Byte-level compression, sponge, streaming and wrapper proofs as described per module. |
| [AES-256](aes256/README.md) · [AES-256-GCM](aes256-gcm/README.md) | Portable block and key schedule, GHASH, CTR and source composition. |
| [ChaCha20](chacha20/README.md) · [Poly1305](poly1305/README.md) · [ChaCha20-Poly1305](chacha20-poly1305/README.md) | Extracted primitives and the end-to-end in-place source composition. |
| [PBKDF2](pbkdf2/README.md) · [scrypt](scrypt/README.md) | Source extraction, bounded arithmetic, and concrete KDF composition. |
| [Shared Lean models](../../src/lean/README.md) | Model-only checks and encodings used across algorithms. |

From the repository root, use the pinned versions and replay commands in each linked guide. Proof receipts should record source and model digests, checked statements, preconditions, standard-library models, axiom audit, and negative controls. The [CI guide](../../.github/README.md) explains how planning, candidate work and reviewed evidence relate. [Portfolio evidence](../../docs/plan/portfolio-verification.md)

同一演算法可能有模型定理、抽取後的原始碼證明與成品證據。請按表選正確的重跑器，核對假設、公理、工具版本和平台。
