# PBKDF2-HMAC-SHA-256

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md) · [繁體中文](#繁體中文)

## Construction and application

PBKDF2 repeatedly applies a pseudorandom function (PRF) to raise the cost of password guesses. This profile keys HMAC-SHA-256 with the password bytes. For output block `i`, the first PRF receives the salt and a one-based 32-bit big-endian index. Each subsequent PRF receives the previous 32-byte result. XOR the results in each chain, concatenate the blocks, and truncate to the requested length. Iterations and output length must be positive, with the RFC output bound of `(2^32 - 1) * 32` bytes and any stricter leaf limits. [RFC 8018 § 5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) · [ABC HMAC-SHA-256](../../mac/hmac-sha256/README.md)

Use this profile when the file, protocol, or deployed system requires PBKDF2 with the SHA-256 PRF. Match the PRF identifier, password byte encoding, salt, iteration count and output length. The PBKDF2 parameters in PKCS #5 default to HMAC-SHA-1 when the PRF field is absent. Generate a fresh random salt for each new record and cap the work derived from stored or remote parameters. PBKDF2 uses little memory and is broadly interoperable. Increasing iterations adds computation while keeping memory requirements per guess low. Where the format permits a choice, compare [Argon2id](../argon2id/README.md) and [scrypt](../scrypt/README.md). [PKCS #5 parameters](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-A.2) · [NIST SP 800-132 for storage applications](https://csrc.nist.gov/pubs/sp/800/132/final)

## Implementations and assurance

Portable Rust `derive(password, salt, iterations, output)` takes a `NonZeroU32` iteration count and caller-owned mutable output. A prepared HMAC context reuses key-pad states across the PRF calls. The other language leaves document their entry points, admission checks and tests. RFC 7914 § 11 supplies examples, including a two-block, 80,000-iteration case. [Rust source and vectors](impl/rust/tests/vectors.rs) · [All 11 languages](impl/README.md) · [RFC test vectors](https://www.rfc-editor.org/rfc/rfc7914.html#section-11)

Lean replays the portable x86-64 Rust derive path from pinned Charon LLBC and composes it with the checked HMAC and SHA-256 operations. It checks validation order, the block and PRF loops, XOR and output writes, and output preservation on validation errors. The single-iteration result discharges both provider calls in the concrete scrypt proof. Exact source correspondence for other languages, target leakage and erasure remain open. [Lean proof and scope](spec/README.md) · [Pinned replay](../../../../tools/verification/pbkdf2/README.md) · [scrypt proof](../scrypt/spec/README.md#concrete-pbkdf2-composition)

## Benchmark

Rust 1.92.0 release builds on Windows x64 measured a 32-byte output at 4,096 iterations. With a 32-byte password, the median moved from 3.401 ms to 1.916 ms across nine measured calls after adopting prepared HMAC. With a 4,096-byte password the medians were 3.405 ms and 1.916 ms. Choose deployed costs based on the actual resource and latency constraints. [Rust benchmark command](spec/README.md) · [Cross-language measurements](../../../../docs/plan/portfolio-verification.md#measured-performance) · [Benchmark methods](../../../../tools/benchmarks/README.md)

## 繁體中文

這個 PBKDF2 方案使用密碼位元組作為 HMAC-SHA-256 金鑰。每個輸出區塊從鹽值與 32 位元大端序、從 1 起算的索引開始，把前一輪的 32 位元組 HMAC 結果送入下一輪，再 XOR 各輪結果。串接各區塊並截斷至所需長度。迭代次數與輸出長度皆為正值，且受 RFC 與各語言的容量限制。 [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2)

適用於指定 PBKDF2-HMAC-SHA-256 的既有格式或系統。互通時應核對 PRF、密碼位元組編碼、鹽值、迭代次數和輸出長度，而 PKCS #5 省略 PRF 欄位時預設為 HMAC-SHA-1。為新紀錄準備獨立隨機鹽值，並限制外部參數可要求的運算量。PBKDF2 相容性廣且記憶體需求小，若格式允許更換，可比較 [Argon2id](../argon2id/README.md#繁體中文) 與 [scrypt](../scrypt/README.md#繁體中文) 的記憶體成本。 [PKCS #5 參數](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-A.2) · [NIST 儲存應用建議](https://csrc.nist.gov/pubs/sp/800/132/final)

可攜式 Rust 由呼叫端提供輸出，以預備好的 HMAC 狀態重複計算 PRF。來源層 Lean 證明涵蓋檢查順序、區塊和迭代迴圈、XOR、輸出寫入及驗證失敗時保留輸出。證明的一次迭代特例用於 scrypt。其他語言的來源對應、側通道與清除仍待驗證。 [11 種語言](impl/README.md) · [形式證明與測試](spec/README.md) · [測試向量](https://www.rfc-editor.org/rfc/rfc7914.html#section-11)

Windows x64 的 Rust 1.92.0 測試以 4,096 次迭代和 32 位元組輸出計時。32 位元組密碼的中位數從 3.401 ms 降至 1.916 ms，4,096 位元組密碼從 3.405 ms 降至 1.916 ms。這些數據量測特定工作負載。 [原生重跑](spec/README.md) · [效能方法](../../../../tools/benchmarks/README.md)
