# scrypt

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md) · [繁體中文](#繁體中文)

## Construction and application

scrypt first uses PBKDF2-HMAC-SHA-256 to fill `p` lanes of `128*r` bytes. ROMix fills a table with successive BlockMix states, then performs a second pass selecting a saved row using the current state's Integerify value. BlockMix uses the Salsa20/8 core. After the lanes are processed, a second PBKDF2 call derives the requested output from the lane bytes. Each PBKDF2 call uses one iteration. The main cost comes from ROMix. [RFC 7914 §§ 2–6](https://www.rfc-editor.org/rfc/rfc7914.html#section-2) · [ABC PBKDF2](../pbkdf2-hmac-sha256/README.md)

Use scrypt for password derivation when a format specifies it or requires a compatible memory-hard KDF. Preserve the exact `N`, `r`, `p`, salt and required output length, and generate a fresh random salt for each new record. ROMix raises the memory cost of guessing and uses data-dependent lookups. Limit memory, work and concurrency before deriving from externally supplied parameters. ABC returns raw derived bytes. Formats such as the scrypt parameters in PKCS #8 specify a separate encoding. [RFC 7914 ASN.1 format](https://www.rfc-editor.org/rfc/rfc7914.html#section-7) · [RFC 7914 security considerations](https://www.rfc-editor.org/rfc/rfc7914.html#section-14) · [Percival's sequential memory-hardness paper](https://www.tarsnap.com/scrypt/scrypt.pdf)

## Implementations and assurance

The CPU and memory cost `N` is a power of two greater than one, the lane size parameter `r` and lane count `p` are positive, and the RFC and target impose further bounds. Portable Rust `Parameters::new(N, r, p)` validates this shape. Its `workspace_size()` reserves `128*r*(p+N+1)` bytes for input lanes, one reusable ROMix table and one BlockMix buffer, subject to checked sizes. `derive` fills caller-owned output and workspace without implicit allocation. Read each leaf for allocation limits and buffer ownership. [Rust source and API](impl/rust/src/lib.rs) · [All 11 languages](impl/README.md)

The x86-64 portable Rust proof checks the extracted parameter constructor and its ordered guards, Salsa20/8, BlockMix, both ROMix passes, and both calls to the actual checked PBKDF2 provider. The concrete derivation returns RFC bytes for admitted password, salt, workspace and output lengths. The repository tests RFC vectors and compares 144 cases with Python's OpenSSL scrypt. Provider-error effects, secret-workspace erasure and hardware leakage require separate evidence. [Proof scope and reproduction](spec/README.md#concrete-pbkdf2-composition) · [RFC vectors](https://www.rfc-editor.org/rfc/rfc7914.html#section-12) · [Differential harness](spec/verify.py)

## Benchmark and follow-up

The alternating-buffer implementation reduces full-lane copies while retaining the same ROMix table and data-dependent access pattern. Across three paired workloads on Windows x64 with an Intel Core i7-12700K, the recorded median changes ranged from −2.4% to +1.0% for C, C++, JavaScript and TypeScript. Direct OpenSSL was faster than both portable ECMAScript implementations for these workloads. Use the archived samples, version pins and baseline to reproduce the comparison. Further work includes source refinement for other leaves and target-specific study of memory traffic, leakage and workspace lifetime. [Raw samples](../../../../docs/status/scrypt-alternating-benchmark.json) · [Reproduction](../../../../tools/benchmarks/README.md#paired-scrypt-romix-measurements) · [Portfolio evidence](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

scrypt 先以 PBKDF2-HMAC-SHA-256 產生 `p` 條、每條 `128*r` 位元組的通道。ROMix 第一輪以 BlockMix 建表，第二輪根據目前狀態選取先前的表列再混合。BlockMix 使用 Salsa20/8 核心。最後將處理後的通道交給第二次 PBKDF2，產生指定長度的金鑰。兩次 PBKDF2 均只跑一次迭代，主要成本在 ROMix。 [RFC 7914 §§2–6](https://www.rfc-editor.org/rfc/rfc7914.html#section-2) · [PBKDF2 方案](../pbkdf2-hmac-sha256/README.md#繁體中文)

適用於指定 scrypt 的密碼紀錄或加密容器。互通時保存 `N`、`r`、`p`、鹽值和輸出長度。為新紀錄產生獨立隨機鹽值，並在接受外部參數前限制記憶體、運算和併發成本。ROMix 增加猜測所需的記憶體，並使用資料相依的查表。可攜式 Rust 接受呼叫端提供的輸出和工作區，基本配置為 `128*r*(p+N+1)` 位元組，容量須通過整數與切片檢查。 [11 種語言與記憶體合約](impl/README.md) · [原始論文](https://www.tarsnap.com/scrypt/scrypt.pdf)

Lean 已將 x86-64 Rust 的參數建構、Salsa20/8、BlockMix、ROMix 和兩次實際 PBKDF2 呼叫接到 RFC 模型。專案重跑 RFC 向量與 144 筆 OpenSSL 差分案例。後續仍需驗證供應者失敗時的副作用、工作區清除和平台洩漏。 [證明與測試](spec/README.md)

在 Windows x64 的三種配對工作負載中，交替緩衝區更新讓 C、C++、JavaScript 和 TypeScript 的各組中位延遲變化介於 −2.4% 和 +1.0%。實際流量與延遲需以所選平台和成本組合量測。 [原始資料](../../../../docs/status/scrypt-alternating-benchmark.json) · [重跑](../../../../tools/benchmarks/README.md#paired-scrypt-romix-measurements)
