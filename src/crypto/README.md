# Cryptographic algorithms

[Source tree](../README.md) · [Language index](../../docs/guides/languages.md) · [繁體中文入口](../../docs/i18n/zh-Hant/README.md)

| Family | Supported tasks and maintained profiles |
| --- | --- |
| [Authenticated encryption](aead/README.md) | Protect confidentiality and integrity with AES-GCM, AES-CCM, ChaCha20-Poly1305, and XChaCha20-Poly1305. |
| [Block and stream ciphers](cipher/README.md) | Study or implement protocol-defined constructions using AES, ChaCha20, and XChaCha20. Protocols that need authenticated messages usually select an AEAD. |
| [Hashes and XOFs](hash/README.md) | SHA-256, SHA-512, SHA3-256, SHAKE256, and BLAKE2b. Keccak-p[1600,24] is the shared auxiliary permutation. |
| [Message authentication](mac/README.md) | HMAC-SHA-256 and one-time Poly1305. |
| [Key derivation](kdf/README.md) | HKDF-SHA-256, PBKDF2-HMAC-SHA-256, scrypt, and Argon2id. |
| [Key agreement and encapsulation](agreement/README.md) | X25519 and ML-KEM-768. |
| [Digital signatures](signature/README.md) | Ed25519, ECDSA P-256/SHA-256, and ML-DSA-65. |

Within an algorithm, start with its README for applications, strengths, trade-offs, literature, and independent evidence. Then use `spec/` for the shared model, `impl/` for language-specific build and API details, and `sdk/` when the algorithm has independently packaged research bindings. Common input contracts and provider dependencies live in [inputs](inputs/README.md) and [providers](providers/README.md). [Qualification matrix](../../docs/plan/multi-language-qualification.md) · [Benchmarks](../../tools/benchmarks/README.md)

## 演算法索引

上表依認證加密、底層密碼、雜湊、訊息認證、金鑰衍生、金鑰協議和簽章分類。各演算法頁均有繁體中文導讀、適用場景、參數與限制，並連到原始文獻、證明範圍、效能量測及各語言 API。工程選型可從[整合指南](../../docs/guides/integration.md)開始，重現實驗可從[研究指南](../../docs/guides/reproducibility.md)開始。

## Extended profiles / 新增方案

The [extended qualification table](../../docs/plan/extended-qualification.md) lists 20 further hash, MAC, KDF, cipher, and AEAD profiles alongside their standards and source. Choose a language in the [extended provider index](providers/extended/README.md). 新增方案的標準、形式化範圍、效能及 11 種語言入口均連結於上。

The [XChaCha qualification report](../../docs/plan/xchacha-qualification.md) covers the extended-nonce stream cipher and AEAD. 從 [XChaCha 語言入口](providers/xchacha/README.md) 查閱互通驗證、模型與平台效能資料。
