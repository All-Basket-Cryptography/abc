# Argon2id v1.3

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md) · [繁體中文](#繁體中文)

## Construction and application

Argon2id derives a raw tag by filling a memory matrix of 1 KiB blocks over one or more passes, then hashing a combination of the final lane blocks. Its first two slices in the first pass use data-independent addressing. The remaining slices use data-dependent addressing. BLAKE2b supplies initial hashing and the variable-length hash used to initialize blocks and generate tags. This profile uses version 1.3, encoded as `0x13`. [RFC 9106 §§ 3.1–3.6](https://www.rfc-editor.org/rfc/rfc9106.html#section-3) · [ABC BLAKE2b](../../hash/blake2b/README.md)

Typical uses are password verification and deriving encryption keys from passphrases. Memory cost raises the resources needed for many guesses, while the verifier also pays that cost per invocation. Set memory, pass count and concurrency budgets on the deployment host. Generate a fresh random salt for each new record and preserve the algorithm, version and cost parameters. RFC 9106 uses a 16-byte salt in both recommended profiles. ABC returns raw tag bytes. The application owns PHC string formatting, constant-time tag comparison and migration of password records. [RFC 9106 parameter selection](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) · [RFC 9106 security considerations](https://www.rfc-editor.org/rfc/rfc9106.html#section-7)

## Implementations and assurance

- The portable Rust and Go cores accept caller-owned output and workspace. Rust `Parameters::new(memory_kib, iterations, lanes)` validates parameters, `workspace_blocks()` reports the rounded matrix size, and `derive` accepts password, salt, optional secret and associated data. The Rust core encodes the original memory request in the prehash, rounds working blocks down to a multiple of four times the lane count, and requires at least eight salt bytes and four tag bytes, subject to width and slice limits. Rust computes lanes serially according to the specified slice dependencies. [Rust source](impl/rust/src/lib.rs) · [Go usage and tests](impl/go/README.md)
- Other language leaves use scoped provider adapters. For example, C, C++ and Swift call OpenSSL, Java and Kotlin use Bouncy Castle, and JavaScript and TypeScript use Node's linked OpenSSL. Each leaf describes its budget and provider scratch-space ownership. [All 11 languages and build paths](impl/README.md)
- Lean 4.31.0 checks matrix rounding, initial and fill indices, and reference-column arithmetic in the bounds model. Rust reproduces the RFC intermediate checkpoints and final tag with secret and associated data. The Rust comparison covers 110 OpenSSL cases, including multi-lane runs, nonaligned memory requests and tags longer than 64 bytes. [Lean model](spec/Argon2idBounds.lean) · [Replay](spec/README.md#conformance) · [RFC test vector](https://www.rfc-editor.org/rfc/rfc9106.html#section-5.3)

## Benchmark and follow-up

With 1,024 KiB, two passes, one lane and a 32-byte tag, the public portfolio benchmark measured approximately 2.36 ms median per call for JavaScript, TypeScript and direct Node OpenSSL on Windows x64, Intel Core i7-12700K, Node 24.12.0 and OpenSSL 3.5.4. The three paths share a provider. The Go leaf also records a caller-owned-workspace workload. [Raw results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#profile-portfolio-benchmark) · [Go benchmark](impl/go/README.md)

Research priorities are source refinement from BLAKE2b through compression, lane scheduling and the tag, and separate analysis of provider allocation, data-dependent addressing and workspace erasure. Integration measurements should include peak memory at expected concurrency. [Verification portfolio](../../../../docs/plan/portfolio-verification.md) · [Biryukov, Dinu and Khovratovich, Argon2 design preprint](https://eprint.iacr.org/2015/430) · [RFC and errata](https://www.rfc-editor.org/info/rfc9106/)

## 繁體中文

Argon2id v1.3（版本欄位 `0x13`）分多次填寫由 1 KiB 區塊組成的記憶體矩陣，最後合併各通道末端區塊並產生指定長度的標籤。第一次掃描的前兩個切片採資料無關定址，其餘採資料相依定址。初始雜湊與可變長度雜湊建在 BLAKE2b 上。 [規格第 3 節](https://www.rfc-editor.org/rfc/rfc9106.html#section-3) · [ABC BLAKE2b](../../hash/blake2b/README.md)

本方案適用於密碼驗證或從通關密語衍生加密金鑰。記憶體成本提高大量猜測所需的資源，也增加服務每次驗證的成本。依延遲和併發需求設定記憶體與輪次上限，為新紀錄產生獨立隨機鹽值，並保存版本、鹽值與成本參數。RFC 的兩組建議設定均使用 16 位元組鹽值。ABC 回傳原始標籤，紀錄格式、定時無關的標籤比對和版本遷移由呼叫端管理。 [參數選擇](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)

可攜式 Rust 與 Go 由呼叫端提供工作區及輸出。Rust 採原始記憶體請求值預雜湊，實際配置向下取整至四倍通道數的倍數。Rust 要求鹽值至少 8 位元組、標籤至少 4 位元組，另受整數與切片上限約束。其他語言包含 OpenSSL 與 Bouncy Castle 等供應者介接，資源預算與緩衝區歸屬依各語言頁面。 [11 種語言入口](impl/README.md) · [規格與重跑](spec/README.md)

Lean 檢查矩陣配置及索引界限。Rust 驗證了含 secret 和 associated data 的 RFC 中間值及標籤，另有 110 筆 OpenSSL 差分結果。公開效能樣本以 1,024 KiB、兩輪、一通道和 32 位元組標籤量得約 2.36 ms，三組 Node API 共用 OpenSSL。後續重點是完整來源對應、定址洩漏、工作區清除，以及目標環境的併發與記憶體量測。 [效能資料](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [效能重跑](../../../../tools/benchmarks/README.md#profile-portfolio-benchmark) · [設計論文預印本](https://eprint.iacr.org/2015/430)
