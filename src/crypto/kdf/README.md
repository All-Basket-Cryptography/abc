# Key derivation functions

[Cryptography directory](../README.md) · [繁體中文](#繁體中文)

A key derivation function (KDF) produces key bytes for a particular purpose. Select the profile based on the type of input, wire-format requirements, and resource budget.

| Profile | Typical application | Main trade-off |
| --- | --- | --- |
| [HKDF-SHA-256](hkdf-sha256/README.md) | Derive separate subkeys from suitable secret key material or an authenticated key exchange. | Inexpensive expansion and context separation. Its speed makes it unsuitable for password stretching. |
| [Argon2id v1.3](argon2id/README.md) | Password verification or password-derived encryption keys when the format supports Argon2id. | Configurable memory, passes and lanes raise guessing cost and require a per-request resource budget. |
| [scrypt](scrypt/README.md) | Password derivation and interoperability with existing scrypt records or encrypted containers. | Memory-hard ROMix requires workspace and uses data-dependent memory accesses. |
| [PBKDF2-HMAC-SHA-256](pbkdf2-hmac-sha256/README.md) | Password-based formats that specify PBKDF2 with the SHA-256 PRF. | Widely deployed, with low memory requirements. Each iteration adds computation. |

Each profile links its C, C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust, Swift, and TypeScript implementations. Consult the leaf README for byte ownership, error behavior, parameter limits, and native provider dependencies. For persisted password records, retain the algorithm identifier, version where applicable, salt, and cost parameters. Define a stable byte encoding at the application boundary and apply resource limits before using stored or remote parameters.

To run the four portable Rust vector suites from the repository root, use the pinned toolchain and shared workspace.

```sh
cargo +1.92.0 test --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-argon2id -p abc-hkdf-sha256 -p abc-pbkdf2-hmac-sha256 -p abc-scrypt
```

For research, record the exact source revision, toolchain, target, input assumptions, and theorem or test entry point. For integration, also verify the provider version, caller and provider memory ownership, and protocol format. Reproduce comparable workloads using public fixtures. [Cross-language qualifications](../../../docs/plan/multi-language-qualification.md) · [Proof and performance evidence](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)

## 繁體中文

金鑰衍生函數（KDF）將輸入材料轉為指定用途的金鑰。選型先確認來源是具備足夠熵的金鑰材料，還是容易被猜測的使用者密碼。

| 方案 | 適用場景 | 選型取捨 |
| --- | --- | --- |
| [HKDF-SHA-256](hkdf-sha256/README.md#繁體中文) | 從金鑰交換結果或既有金鑰材料衍生用途分離的子金鑰。 | 速度快，能區分用途。缺少提高密碼猜測成本的機制。 |
| [Argon2id v1.3](argon2id/README.md#繁體中文) | 格式支援 Argon2id 的密碼驗證或密碼衍生金鑰。 | 記憶體、輪次與通道數可調，需控制併發工作量。 |
| [scrypt](scrypt/README.md#繁體中文) | 與既有 scrypt 密碼紀錄或加密容器互通。 | ROMix 提高記憶體成本，存取位置依資料而變。 |
| [PBKDF2-HMAC-SHA-256](pbkdf2-hmac-sha256/README.md#繁體中文) | 格式指定 PBKDF2 且 PRF 為 HMAC-SHA-256。 | 生態系相容性廣，主要用迭代次數提高運算成本，記憶體需求低。 |

每個方案都能進入 11 種語言的實作頁，查詢 API、緩衝區所有權、參數限制和供應者依賴。持久化密碼紀錄時，保存演算法識別、適用版本、鹽值和成本參數。由應用層定義穩定的密碼位元組編碼，並在使用外部參數前檢查成本上限。可從專案根目錄執行上方指令，重跑四種可攜式 Rust 向量測試。研究與產業整合都應以明確的來源修訂、工具鏈、平台和工作負載解讀證據。 [跨語言驗證](../../../docs/plan/multi-language-qualification.md) · [證明與量測](../../../docs/plan/portfolio-verification.md) · [效能重跑](../../../tools/benchmarks/README.md)
