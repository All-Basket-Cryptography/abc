# Portable PBKDF2-HMAC-SHA-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-pbkdf2-hmac-sha256` crate](Cargo.toml) exposes
[`derive`](src/lib.rs) with password and salt bytes, a
`NonZeroU32` iteration count and nonempty caller output.
It reuses the prepared ABC HMAC-SHA-256 state. The one-based
counter limits the output to `(2^32 - 1) × 32` bytes. Apply a much
smaller workload limit at the application boundary.

Tests cover RFC vectors and independently checked long passwords.
[Source refinement](../../spec/README.md) connects the actual HMAC
provider, iteration, XOR and output copying on x86-64.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-pbkdf2-hmac-sha256
```

## 繁體中文

`derive` 接受密碼與 salt、非零迭代次數及呼叫者的非空輸出緩衝區。
系統應限制要求的成本與輸出長度。[來源精化](../../spec/README.md)
在 x86-64 連接實際 HMAC、迭代、XOR 與輸出複製。
