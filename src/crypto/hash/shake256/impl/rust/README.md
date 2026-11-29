# Portable SHAKE256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-shake256` crate](Cargo.toml) provides [`Shake256::update`,
`finalize` and `Reader::read`](src/lib.rs). Read any caller-selected
number of bytes, in one output buffer or successive reads from the
same cursor. The one-shot `xof` fills the chosen destination length.

Tests cover known output, block-rate boundaries and late reads.
The [source evidence](../../spec/README.md) checks the Rust byte
absorption, finalization, reading and one-shot output against FIPS 202
within the modeled x86-64 and standard-library scope.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-shake256
```

## 繁體中文

先吸收輸入，再以 `finalize` 取得讀取器。多次 `read` 共用同一輸出位置；
`xof` 則一次填滿指定緩衝區。[驗證文件](../../spec/README.md) 說明
FIPS 202 規格、分段讀取與 x86-64 Rust 來源範圍。
