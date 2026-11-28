# Portable SHA-512 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-sha512` crate](Cargo.toml) provides [`Sha512::new`,
`update`, `finalize` and `digest`](src/lib.rs). Streaming finalization
consumes the context and returns 64 bytes. An update exceeding the
byte-oriented FIPS 180-4 length bound returns `MessageTooLong` with
the existing context preserved.

Tests cover known answers, split input and length rejection.
The [x86-64 source replay](../../spec/README.md) checks compression,
padding, streaming and one-shot bytes under the declared source
translation and library contracts.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-sha512
```

## 繁體中文

`update` 可接收分段任意長度資料，`finalize` 消耗狀態並傳回 64 位元組。
超出長度界線時保留原狀態。[來源重跑](../../spec/README.md) 涵蓋
x86-64 壓縮、填補、串流及單次 API。
