# Formal and repository verification

[Tools](../README.md) · [Research replay](../../docs/guides/reproducibility.md) · [Trust policy](../../docs/security/trust-and-source-policy.md)

Choose a replay by the evidence you need. A model theorem establishes a property of the specification. Source refinement checks a named implementation against a model under the stated assumptions. Runtime tests and artifact checks exercise the listed provider, platform and build.

| Replay | What is checked |
| --- | --- |
| [Toolchain probe](probe/README.md) | Isolated arithmetic example for pinned extraction, Lean and native fuzz tooling. |
| [SHA-256 core](../../src/crypto/hash/sha256/impl/rust/formal/README.md) · [HMAC and HKDF](hmac-hkdf/README.md) | Source-derived contracts and composed Rust results at the recorded entry points. |
| [SHA-512](sha512/README.md) · [Keccak/SHA3/SHAKE](keccak/README.md) | Byte-level compression, sponge, streaming and wrapper proofs as described per module. |
| [AES-256](aes256/README.md) · [AES-256-GCM](aes256-gcm/README.md) | Portable block and key schedule, GHASH, CTR and source composition. |
| [ChaCha20](chacha20/README.md) · [Poly1305](poly1305/README.md) · [ChaCha20-Poly1305](chacha20-poly1305/README.md) | Extracted primitives and the end-to-end in-place source composition. |
| [XChaCha profiles](../../src/internal/providers/xchacha/rust/spec/README.md) | Reference-model proofs for subkey derivation, stream bounds and authenticated decryption. |
| [PBKDF2](pbkdf2/README.md) · [scrypt](scrypt/README.md) | Source extraction, bounded arithmetic, and concrete KDF composition. |
| [Shared Lean models](../../src/lean/README.md) | Model-only checks and encodings used across algorithms. |

From the repository root, use each guide's pinned tools and target platform. Keep the source and model digests, checked statements, preconditions, standard-library models, axiom audit, and negative controls with the proof receipt. [CI and reviewed evidence](../../docs/architecture/ci.md) · [Portfolio evidence](../../docs/plan/portfolio-verification.md)
