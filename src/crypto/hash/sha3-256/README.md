# SHA3-256

[Hash functions / 雜湊總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

SHA3-256 produces a fixed 32-byte digest using the FIPS 202 sponge over
Keccak-p[1600,24]. It absorbs input at a 136-byte rate, leaving a 512-bit
capacity, and applies the byte-aligned domain padding beginning with `0x06`.
Use it when the protocol specifies a fixed SHA-3 digest. NIST lists 128-bit
collision strength and 256-bit preimage strength for SHA3-256. Its domain
padding determines the wire output. [FIPS 202 §§ 4–6 and Table 4](https://doi.org/10.6028/NIST.FIPS.202)

The `abc-sha3-256` Rust crate exposes the allocation-free, byte-oriented
`digest(message) -> [u8; 32]`. The 11 ABC language entries document their own
APIs and package boundaries. The shared Keccak helper implements the common
permutation and rate-block absorption. Use SHAKE256 for a protocol that
explicitly requests extendable output. [Rust package](impl/rust/Cargo.toml) · [Keccak helper](../keccak-p1600/README.md) · [SHAKE256](../shake256/README.md)

Lean checks the byte encoding and connects the portable Rust digest path to
the FIPS bit sponge through the pinned Charon permutation and wrapper
models. The padding proof includes the tail where the domain and terminal
bits occupy the same byte. Known-answer and boundary tests exercise the
public API. [Encoding model](spec/Sha3Encoding.lean) · [Source replay](../../../../tools/verification/keccak/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [NIST validation resources](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha3-256
python -B tools/verification/keccak/check_wrappers.py --negative-controls
```

The public benchmark checks output against Node OpenSSL and measures the
complete one-shot call, including allocation. Use the same runtime, workload
and provider to reproduce it. The roadmap includes source correspondence for
other language paths and emitted-code, timing, and target performance
qualification. [Hash benchmark reproduction](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

SHA3-256 用 Keccak-p[1600,24] 的海綿結構產生固定 32 位元組摘要。每次吸收 136 位元組，容量保留 512 位元，位元組對齊時以 `0x06` 開頭的域分隔填充。適用於指定固定 SHA-3 摘要的協定。NIST 列出的碰撞安全強度為 128 位元，原像安全強度為 256 位元。
[FIPS 202 §§ 4–6 與表 4](https://doi.org/10.6028/NIST.FIPS.202)

Rust 提供單次 `digest`，傳入位元組切片並取得 32 位元組結果，過程無須配置堆積空間。其他 10 種語言的入口與套件列在實作索引。若協定需要逐段讀取可延伸輸出，選用其指定的 SHAKE256 組合。
[11 種語言實作](impl/README.md) · [共用 Keccak](../keccak-p1600/README.md) · [SHAKE256](../shake256/README.md)

Lean 對照可攜 Rust 擷取模型與 FIPS 的逐位元海綿，包括尾端只剩一個可填充位元組的情況。可重跑已知答案、輸入邊界和原始碼變異測試。公開輸入量測包含完整單次呼叫，可用固定版本和相同工作負載重現。後續要把證明與機器碼及洩漏驗證擴展到更多實作。
[編碼規格](spec/Sha3Encoding.lean) · [測試向量](impl/rust/tests/vectors.rs) · [原始碼重播](../../../../tools/verification/keccak/README.md) · [效能重現](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
