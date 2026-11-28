# Digital signatures

[Cryptography catalog](../README.md) · [繁體中文](#繁體中文)

A signature binds exact message bytes to a signing key and permits public
verification. Artifact signing, identity assertions and protocol handshakes
also need an authenticated association between the verification key and
its owner. Key provenance, revocation, encoding and the application domain
remain part of the enclosing system.

| Profile | Interface and selection |
| --- | --- |
| [Pure Ed25519](ed25519/README.md) | 32-byte public key and 64-byte signature. Choose when the protocol requires Pure Ed25519 and supports ABC's strict verification policy. |
| [Deterministic ECDSA P-256/SHA-256](ecdsa-p256-sha256/README.md) | SEC 1 public point and a 64-byte fixed-width signature. Match the protocol's DER or raw representation and S policy explicitly. |
| [Pure deterministic ML-DSA-65](ml-dsa-65/README.md) | FIPS 204 post-quantum signature with a 1,952-byte public key, 3,309-byte signature and an optional context. Check record and certificate size budgets. |

Where multiple suites are possible, the protocol or signed envelope
should bind the selected algorithm and message interpretation. Use each
SDK's conformance evidence for key import, strict decoding, negative
tests and runtime scope. Benchmarks distinguish signing, verification,
message size and key import. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Benchmark guide](../../../tools/benchmarks/README.md)

## 繁體中文

數位簽章將特定位元組訊息綁定至簽章金鑰。應用場景包括發行物完整性、
可驗證身分聲明及通訊交握。系統須建立公鑰與持有者的信任關係，處理
撤銷與金鑰輪替，並約定簽署的原始位元組及應用領域。

- [Ed25519](ed25519/README.md) 提供精簡公鑰和簽章，採嚴格編碼檢查。
- [確定性 ECDSA P-256](ecdsa-p256-sha256/README.md) 適用於指定 P-256 和 SHA-256 的既有生態，須確認 DER、固定寬度格式及 low-S 規則。
- [ML-DSA-65](ml-dsa-65/README.md) 提供後量子簽章，採用前請確認較大的公鑰、簽章與協定訊框成本。

各方案頁列出互通、來源對應、部署平台及效能範圍。產業部署可依實際
簽章、驗章與匯入工作負載重跑測試，學術研究可由公開規格、測試向量和
已建模的性質著手。
