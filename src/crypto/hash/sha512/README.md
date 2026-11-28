# SHA-512

[Hash functions / 雜湊總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

SHA-512 is the full 64-byte SHA-2 digest. It processes 128-byte blocks with
64-bit arithmetic, an 80-word schedule, and a 128-bit big-endian bit-length
field in the padding. Use it when a format names SHA-512 or needs its full
output. NIST lists a 256-bit collision strength for the full digest. The
separately specified SHA-512/256 variant uses its own initialization and
32-byte output. [FIPS 180-4 §§ 4–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 Table 4](https://doi.org/10.6028/NIST.FIPS.202)

The `abc-sha512` Rust crate exposes `digest(input)` and a streaming `Sha512`
with `new`, `update`, and consuming `finalize`. The byte API admits at most
`2^125 - 1` bytes and preserves state on an overlength update. The 11 language
entries describe their result representation, buffer behavior, and package
names. Use SHA-256 when the protocol specifies the smaller SHA-2 digest.
[Rust package](impl/rust/Cargo.toml) · [Language APIs](impl/README.md) · [SHA-256](../sha256/README.md)

The x86-64 Rust proof uses pinned Charon LLBC and Lean to check compression,
stream initialization, accepted and rejected updates, both final padding
paths, digest serialization and the public one-shot wrapper. The independent
vector suite exercises `abc`, the empty message and split points near final
block boundaries. Other lanes also include model evidence for the Go
schedule ring, C length counter, or split-word arithmetic where applicable.
[Specification](spec/README.md) · [Source replay](../../../../tools/verification/sha512/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [NIST validation resources](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha512
python -B tools/verification/sha512/check_api_source.py --negative-controls
```

Performance depends on word operations, platform dispatch and message size.
Use the recorded public-input measurements for reproducible comparisons.
The roadmap includes further language source correspondence and qualification
of compiled binaries and leakage on selected targets.
[Benchmark reproduction](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

SHA-512 輸出完整的 64 位元組 SHA-2 摘要。它以 128 位元組為一區塊，用 64 位元字運算和 80 字訊息排程更新狀態，填充時寫入 128 位元大端序的位元長度。協定指定 SHA-512 時須使用這項完整輸出。NIST 列出的完整摘要碰撞強度為 256 位元。SHA-512/256 則有各自指定的初始值與 32 位元組輸出。
[FIPS 180-4 §§ 4–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 表 4](https://doi.org/10.6028/NIST.FIPS.202)

Rust 可直接呼叫 `digest`，也可逐段 `update` 後以 `finalize` 取得摘要。最多允許 `2^125 - 1` 位元組。累計長度超限時，原有串流狀態會保留。各語言的資料表示、套件入口及緩衝區行為列於實作索引。
[11 種語言實作](impl/README.md) · [Rust 套件](impl/rust/Cargo.toml) · [SHA-256](../sha256/README.md)

在 x86-64 Rust 路徑，Lean 已驗證壓縮迴圈、串流狀態、拒絕前的檢查、兩種最後填充情況，以及摘要序列化與單次入口。Rust 向量測試包含空訊息、`abc` 和區塊邊界的各種分段。其他語言另有相應的模型或測試。後續需補足各來源的完整對應證明及目標平台的機器碼、洩漏與效能驗證。
[規格與證明](spec/README.md) · [Rust 向量](impl/rust/tests/vectors.rs) · [效能重現](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
