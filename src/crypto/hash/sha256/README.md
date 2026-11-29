# SHA-256

[Hash functions / 雜湊總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

SHA-256 is the 256-bit digest in the SHA-2 family. It pads the message with a
64-bit big-endian bit length, expands each 64-byte block to 64 schedule words,
and updates a state of eight 32-bit words. Use it when a protocol specifies a
32-byte SHA-2 digest, such as a signed manifest or a content identifier. NIST
lists 128 bits of collision strength for the full digest. Shared-key
authentication uses HMAC-SHA-256, which provides the proper keyed construction.
[FIPS 180-4 §§ 5–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 Table 4](https://doi.org/10.6028/NIST.FIPS.202) · [HMAC-SHA-256](../../mac/hmac-sha256/README.md)

The Rust crate exposes `digest(message)`, `Sha256::new()`, `update(chunk)`,
and consuming `finalize()`. It returns a 32-byte digest and rejects an update
before changing state if the total message would exceed `2^61 - 1` bytes.
The 11 language entries document their own names, packaging, and streaming
contracts. Algorithm-local SDK material covers native packages and bindings
as well as npm and WASI. [Rust package](impl/rust/Cargo.toml) · [SDK directory](sdk/) · [npm SDK](sdk/npm/README.md) · [WASI SDK](sdk/wasi/README.md)

Lean checks the independent FIPS model and the pinned Charon/Aeneas extraction
of the Rust byte API. The source theorems cover the one-shot digest, accepted
streaming, rejected updates, and finalization of arbitrary finite traces. The
known-answer fixtures and native tests cover representative inputs and update
boundaries. [Lean specification](spec/Sha256Spec.lean) · [Source proof and replay](impl/rust/formal/README.md) · [Vector fixtures](spec/vectors.json) · [Rust tests](impl/rust/tests/vectors.rs)

```sh
python -B src/lean/check.py sha256
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha256
```

One recorded run measured a 2.992 µs median for a 1 KiB one-shot digest using
the portable Rust build on Windows x64 and an Intel Core i7-12700K. Use the
recorded toolchain and workload to reproduce the comparison. The qualification
roadmap includes additional language and ABI correspondence and target-specific
proof of compiled leakage when this hash processes secret material.
[Recorded SHA-256 measurement](../../../../docs/status/abc-039-benchmark.md) · [Benchmark reproduction](../../../../tools/benchmarks/README.md) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

SHA-256 屬於 SHA-2，輸出 32 位元組。它將 64 位元大端序的位元長度附在填充訊息末尾，再以 64 位元組為一區塊更新八個 32 位元狀態字。適用於明確指定 SHA-256 的格式，例如有可信摘要或簽章的檔案清單。完整摘要的碰撞安全強度列為 128 位元。需要共享金鑰驗證時，使用 HMAC-SHA-256。
[FIPS 180-4 §§ 5–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 表 4](https://doi.org/10.6028/NIST.FIPS.202) · [HMAC-SHA-256](../../mac/hmac-sha256/README.md)

Rust 提供單次 `digest`，也可建立 `Sha256`，依序呼叫 `update` 後以 `finalize` 消耗狀態並取得摘要。累計超過 `2^61 - 1` 位元組會在寫入狀態前拒絕。其他語言的入口、套件與串流差異列在實作索引。需要跨語言介面時，可從演算法下的 SDK 目錄查找。
[11 種語言實作](impl/README.md) · [SDK](sdk/)

Lean 對照獨立的 FIPS 模型與固定工具鏈擷取的 Rust 模型，證明單次摘要、分段輸入、溢位拒絕及最終輸出。可用上方命令重跑已知答案與邊界測試。已記錄的 Windows x64 公開輸入量測中，1 KiB 單次雜湊的中位數為 2.992 µs。後續工作是擴展其他語言、ABI 與目標機器碼的證據，並針對秘密輸入另行驗證洩漏。
[規格模型](spec/Sha256Spec.lean) · [原始碼精化](impl/rust/formal/README.md) · [測試向量](spec/vectors.json) · [量測紀錄](../../../../docs/status/abc-039-benchmark.md) · [效能重現](../../../../tools/benchmarks/README.md) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
