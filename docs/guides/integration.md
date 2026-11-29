# Integration and interoperability

[Guides](README.md) · [繁體中文](#產業整合與互通)

ABC is useful for comparing library choices, validating interoperability, and reproducing evidence on a candidate platform. Use established protocol and format specifications to choose the combination of primitives, parameter suite, and message encoding. [Algorithm directory](../../src/crypto/README.md)

| Need | Starting point | Integration questions |
| --- | --- | --- |
| Protect application data in transit or at rest | [Authenticated encryption](../../src/crypto/aead/README.md) | How does the format encode a nonce, ciphertext, tag and associated data? Who enforces nonce uniqueness per key, key-usage limits and rotation? Can callers access plaintext only after verification succeeds? |
| Generate a digest, keyed authenticator or XOF | [Hashes](../../src/crypto/hash/README.md) · [MACs](../../src/crypto/mac/README.md) | Does the protocol require authentication or a public digest? Are output length, tag length and domain separation explicit? |
| Derive keys or process a low-entropy password | [Key derivation](../../src/crypto/kdf/README.md) | Does the input start with sufficient entropy for HKDF, or is a password cost function needed? Where are the salt, work parameters and format version stored and bounded? |
| Establish a shared secret | [Key agreement and encapsulation](../../src/crypto/agreement/README.md) | How are peers, public keys and transcripts authenticated? Which protocol specifies the KDF, key encoding, and any hybrid or migration rules? |
| Authenticate signed data | [Signatures](../../src/crypto/signature/README.md) | What canonical encoding, signature format and public key validation does the protocol require? Is the exact curve or post-quantum parameter set specified? |

## Evaluate a specific integration

1. Choose the algorithm and exact interoperable profile before choosing a provider. Use the [qualification matrix](../plan/multi-language-qualification.md) to distinguish original-language cores, runtime providers, and bindings.
2. Choose a target and resolve every dispatched path, including fallback, with a real package or native build. Record runtime versions, feature flags, architecture and the provider identity the application observes.
3. Reproduce known answers and cross-provider interoperability using the actual wire bytes. Exercise documented invalid inputs and failure paths, including output-buffer ownership and error behavior.
4. Apply operational policy for key generation, storage, rotation, zeroization, nonce assignment, and resource limits. Consider target-specific side-channel evidence and dependency maintenance in the same review.
5. Measure representative payloads and production build options. Track latency, throughput and resource costs with the [benchmark method](../../tools/benchmarks/README.md). Record the output of the exact measured and packaged provider.
6. Review release evidence and maintenance commitments before deployment. The current portfolio participates in the research qualification path. See the [acceptance record](../status/acceptance.md) and [trust policy](../security/trust-and-source-policy.md).

## Modular SDKs

Language entry points are grouped per algorithm under its `impl/` directory. The [language index](languages.md) leads to the concrete implementation and tests. The separate [SHA-256 SDK directory](../../src/crypto/hash/sha256/sdk/README.md) contains package and binding research for that algorithm. Each entry documents the platform and package workflow available for it. [Release and clean-consumer tools](../../tools/release/README.md)

## 產業整合與互通

依協定和資料格式選定演算法、參數、序列化及失敗語意。固定實際語言、provider、平台與 fallback 後，再用原始位元組重跑向量和跨實作測試。部署評估還需記錄需要的金鑰管理、nonce 分配、資源限制、旁通道證據和維護條件。

- 保護資料時，從 [AEAD](../../src/crypto/aead/README.md) 開始，明確規範 nonce、AAD、密文和標籤。只有認證成功的資料可以交給應用層。
- 對外驗證資料完整性先確認是否需要金鑰。使用[雜湊](../../src/crypto/hash/README.md)時記錄輸出長度，使用 [MAC](../../src/crypto/mac/README.md)時還要記錄金鑰、標籤與使用次數的限制。
- 密碼輸入先比較[密碼 KDF](../../src/crypto/kdf/README.md)的記憶體與延遲需求。高熵材料的金鑰衍生可讀取 HKDF 及其情境標記。
- 金鑰交換及簽章需確認同儕身分、公開金鑰、訊息的規範化編碼與簽章格式。[金鑰協議](../../src/crypto/agreement/README.md) · [簽章](../../src/crypto/signature/README.md)
- 執行效能測試前先確認互通結果。部署時用實際成品重跑測試，依 [驗收紀錄](../status/acceptance.md)核對已覆蓋和仍待驗證的範圍。
