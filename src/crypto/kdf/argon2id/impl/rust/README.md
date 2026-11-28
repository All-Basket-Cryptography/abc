# Portable Argon2id v1.3 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-argon2id` crate](Cargo.toml) runs RFC 9106 lanes serially.
Create [`Parameters`](src/lib.rs) from memory KiB, passes and lanes
and size a caller-owned `Block` array with `workspace_blocks`.
`derive` takes the password, salt, optional secret and associated data,
and fills the caller's tag buffer. The workspace retains derived
material after use. Apply application cost caps and handle erasure.

Tests cover RFC 9106 input with secret and associated data, rounded
memory and rejection without writes. [Lean bounds and differential
checks](../../spec/README.md) cover modeled memory and indexing.
Full BLAKE2b composition, matrix and source correctness remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-argon2id
```

## 繁體中文

此實作循序處理 lanes。由 `workspace_blocks` 配置工作區，呼叫
`derive` 時提供密碼、salt、可選的 secret 和附加資料。作業後工作區
仍含衍生資料，呼叫者負責成本上限及清除。
[證明與測試](../../spec/README.md) 涵蓋工作區與索引界線。
