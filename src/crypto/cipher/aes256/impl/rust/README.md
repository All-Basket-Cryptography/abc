# Portable AES-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-aes256` crate](Cargo.toml) exposes [`Aes256::new`,
`encrypt` and `decrypt`](src/lib.rs). Construction expands a 32-byte
key. The two block operations transform a mutable 16-byte array. Use
the enclosing authenticated mode for application messages.

Tests cover known answers and byte substitutions. The
[portable x86-64 source refinement](../../spec/README.md) checks the
complete schedule and both block directions against FIPS 197.
Compiled behavior and other backends have separate evidence requirements.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-aes256
```

## 繁體中文

`Aes256::new` 擴展 32 位元組金鑰，加解密各處理一個 16 位元組區塊。
[Lean 與重跑指南](../../spec/README.md) 涵蓋 FIPS 197 排程與正反向
輪函數。應用訊息應使用協定指定的認證加密模式。
