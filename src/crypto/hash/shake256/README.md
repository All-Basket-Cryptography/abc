# SHAKE256

[Hash functions / 雜湊總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

SHAKE256 is a FIPS 202 extendable-output function. It absorbs bytes into a
Keccak sponge at a 136-byte rate and squeezes as many bytes as the caller
requests. Byte-aligned padding starts with `0x1f`. For an output of `d` bits,
NIST lists `min(d/2, 256)` bits of collision strength. Outputs requested
for the same message share a prefix. Use protocol-defined output lengths
and separate roles with the prescribed domain mechanism, such as cSHAKE
customization when specified. [FIPS 202 § 6.2 and Appendix A](https://doi.org/10.6028/NIST.FIPS.202) · [SP 800-185](https://doi.org/10.6028/NIST.SP.800-185)

The Rust crate exposes `xof(input, output)` for a caller-owned output slice.
For incremental use, absorb bytes with `Shake256::update`, consume the
absorber with `finalize`, and request blocks or shorter pieces with
`Reader::read`. Multiple reads continue from the current cursor and an
empty read preserves it. The 11 language entries give corresponding
one-shot and streaming APIs where supported. [Rust package](impl/rust/Cargo.toml) · [Shared permutation](../keccak-p1600/README.md) · [Fixed-output SHA3-256](../sha3-256/README.md)

The pinned Charon and Lean replay covers Rust initialization, absorption,
padding, finalization, the reader cursor, and one-shot `xof`. Finite input
and read partitions produce the FIPS bit sponge output, including across
rate boundaries. Native tests include known answers and late-output
comparisons with independent output. [Specification](spec/README.md) · [Source replay](../../../../tools/verification/keccak/README.md) · [Rust vectors](impl/rust/tests/vectors.rs)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-shake256
python -B tools/verification/keccak/check_wrappers.py --negative-controls
```

Measure both input length and requested output length. A longer read may
cross additional sponge blocks and exercise different cursor paths. The
roadmap includes checking more language implementations and profiling the
resulting binaries under the intended output patterns.
[Paired Keccak benchmark](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

SHAKE256 是 FIPS 202 的可延伸輸出函式。它以 136 位元組速率吸收，位元組對齊的域填充以 `0x1f` 開頭，再依需求擠出輸出。同一訊息的短輸出會是長輸出的前綴。若輸出 `d` 位元，碰撞安全強度為 `min(d/2, 256)` 位元，例如讀取 32 位元組時為 128 位元。不同用途應依協定指定的輸出長度及域分隔方式處理。
[FIPS 202 § 6.2 與附錄 A](https://doi.org/10.6028/NIST.FIPS.202) · [SP 800-185](https://doi.org/10.6028/NIST.SP.800-185)

Rust 的 `xof(input, output)` 會填滿呼叫者提供的緩衝區。串流用法是以 `update` 逐段吸收，`finalize` 取得 reader，再用 `Reader::read` 按需求讀取。多次讀取會延續原有位置，讀取空緩衝區則保留位置。各語言支援的入口列於實作索引。
[11 種語言實作](impl/README.md) · [共用 Keccak](../keccak-p1600/README.md) · [固定長度 SHA3-256](../sha3-256/README.md)

Lean 證明 Rust 建構、吸收、填充、游標及輸出等路徑與 FIPS 一致，也驗證串流輸出等於單次 `xof`。測試包含跨速率區塊及後段輸出。效能重現需同時固定輸入和輸出長度，後續則需擴展其他語言的原始碼、機器碼與洩漏證據。
[規格與證明](spec/README.md) · [Rust 向量](impl/rust/tests/vectors.rs) · [效能重現](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
