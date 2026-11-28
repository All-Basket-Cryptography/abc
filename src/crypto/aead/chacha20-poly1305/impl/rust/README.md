# Portable ChaCha20-Poly1305 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-chacha20-poly1305` crate](Cargo.toml) combines ABC
ChaCha20 and incremental Poly1305. The [public entry points](src/lib.rs)
seal and open a mutable payload with a 32-byte key, 12-byte nonce,
AAD and detached 16-byte tag. Open verifies the tag before writing
plaintext. Allocate unique encryption nonces per key.

Tests cover the RFC AEAD vector and each changed byte of an invalid
tag. [Source composition](../../spec/README.md) connects the actual
x86-64 stream and MAC providers to the public API and proves ciphertext
preservation after rejection. Compiled leakage and erasure remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-chacha20-poly1305
```

## 繁體中文

Rust 的 `seal_in_place` 與 `open_in_place` 使用獨立標籤並原地處理
資料。呼叫者須在相同金鑰下分配不重複的 nonce。
[Lean 組合證明](../../spec/README.md) 驗證實際串流與 MAC 提供者、
完整標籤驗證及拒絕後密文不變。
