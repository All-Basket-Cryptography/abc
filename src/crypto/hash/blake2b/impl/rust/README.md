# Portable BLAKE2b in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-blake2b` crate](Cargo.toml) implements unkeyed sequential
BLAKE2b. Choose a size from 1 through 64 bytes with
[`Blake2b::new`](src/lib.rs), then call `update` and `finalize` into
an equal-length buffer. Finalization takes a snapshot of the stream.
The one-shot `digest` infers its output size from the destination.

Tests cover the RFC example, final blocks, two-chunk splits and
snapshot errors. Lean checks the [final-block buffer model](../../spec/Blake2bBuffer.lean).
The complete portable compression and streaming source refinement remains open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-blake2b
```

## 繁體中文

此實作支援無金鑰循序 BLAKE2b。建立時指定 1 至 64 位元組長度，
`finalize` 以目前狀態產生摘要。測試涵蓋末區塊與分段輸入，
[Lean 模型](../../spec/Blake2bBuffer.lean) 證明末區塊緩衝算術。
