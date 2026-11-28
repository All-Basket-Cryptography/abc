# Key establishment

[Cryptography catalog](../README.md) · [繁體中文](#繁體中文)

Key establishment produces secret material for an authenticated protocol.
ABC includes a Diffie–Hellman primitive and a post-quantum key-encapsulation
mechanism. Their key and message formats, interaction patterns and trust
assumptions differ.

| Profile | What crosses the wire | Deployment fit |
| --- | --- | --- |
| [X25519](x25519/README.md) | Each party contributes a 32-byte public value | An authenticated protocol specified for Curve25519 Diffie–Hellman |
| [ML-KEM-768](ml-kem-768/README.md) | A 1,184-byte encapsulation key and a 1,088-byte ciphertext | A protocol that specifies FIPS 203 ML-KEM-768 and its key and ciphertext encoding |

Authenticate the exchange, bind the transcript and identities as the
protocol specifies, and derive traffic keys through the protocol's KDF.
Handle entropy failures and secret lifetimes explicitly. Use the protocol's
defined hybrid combiner when both classical and post-quantum components
are required. Differential tests and exact proof scopes are available by
profile and platform. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Performance and proof evidence](../../../docs/plan/portfolio-verification.md)

## 繁體中文

金鑰建立為經過身分認證的協定產生共享祕密。

- [X25519](x25519/README.md) 適用於指定 Curve25519 Diffie–Hellman 的協定。雙方交換 32 位元組公開值。
- [ML-KEM-768](ml-kem-768/README.md) 適用於已規定 FIPS 203 參數及封裝格式的後量子協定，交換封裝公鑰及密文。

請依協定驗證身分，將握手記錄和公開值綁入後續金鑰導出，並管理亂數、
重試與祕密生命週期。混合式交握採用協定指定的組合規則。兩個方案的
指南各自說明輸入驗證、互通測試、Lean 證明邊界及可重現量測。
