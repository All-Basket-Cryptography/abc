# Message authentication codes / 訊息驗證碼

[Cryptography index / 密碼學總覽](../README.md)

## English

A message authentication code (MAC) lets parties sharing a secret check that
a message and tag agree. Authenticate the protocol-defined bytes, including
any context or sequence number the protocol binds. Check tags with the
protocol's comparison rule before acting on data. Replay prevention and
confidentiality require protocol support. [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html) · [RFC 8439 § 4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4)

| Algorithm | Key contract and typical use |
| --- | --- |
| [HMAC-SHA-256](hmac-sha256/README.md) | Reusable secret key and 32-byte tag. Use for standardized keyed authentication and as the PRF in HKDF or PBKDF2. |
| [Poly1305](poly1305/README.md) | Fresh, unpredictable 32-byte key per message and 16-byte tag. ChaCha20-Poly1305 derives the key from a unique nonce. |

Each algorithm page links 11 language implementations and identifies the
tested provider paths and proof claims. Use [AEAD](../aead/README.md) when the
protocol needs confidentiality together with authentication. The remaining
qualification work includes source correspondence across the other language
paths, target leakage checks and secret-state erasure evidence.
[Portfolio verification](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)

## 繁體中文

訊息驗證碼（MAC）讓持有共享秘密金鑰的雙方核對訊息與標籤。驗證時依協定定義的位元組順序處理資料，並納入協定指定的上下文或序號。應先比對標籤，再處理資料。防重放與機密性由上層協定提供。
[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html) · [RFC 8439 § 4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4)

- [HMAC-SHA-256](hmac-sha256/README.md) 可用同一秘密金鑰驗證多筆訊息，完整標籤為 32 位元組，也是 HKDF 與 PBKDF2 使用的偽隨機函式。
- [Poly1305](poly1305/README.md) 每次驗證使用新的、不可預測的 32 位元組金鑰，輸出 16 位元組標籤。ChaCha20-Poly1305 會從唯一的 nonce 衍生該次的金鑰。

各頁連到 11 種語言實作、驗證向量及原始碼證明。若協定同時需要機密性與認證，請從 [AEAD](../aead/README.md) 查找。後續驗證重點包括其他語言的原始碼對應、目標平台的洩漏分析，以及金鑰與衍生狀態的清除。
[整體驗證與適用範圍](../../../docs/plan/portfolio-verification.md) · [效能量測重現](../../../tools/benchmarks/README.md)
