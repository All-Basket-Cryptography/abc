# Portable ChaCha20 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-chacha20` crate](Cargo.toml) exposes
[`apply_keystream`](src/lib.rs) for a 32-byte key, 12-byte nonce,
32-bit initial counter and caller buffer. It validates the whole
counter range before writing, then XORs the exact full and partial
block bytes. Pair the primitive with protocol authentication.

Tests cover the RFC ciphertext and exhaustion boundary.
[Source refinement](../../spec/README.md) checks the extracted block
and stream operations, including rejection without writes. Compiled
side-channel evidence remains separate.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-chacha20
```

## 繁體中文

`apply_keystream` 在寫入前檢查完整計數器範圍，再依輸入長度進行 XOR。
[來源精化](../../spec/README.md) 證明區塊、串流、末端片段及耗盡時保留
緩衝區。需要認證時採用協定指定的 AEAD。
