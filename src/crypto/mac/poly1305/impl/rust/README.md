# Portable Poly1305 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-poly1305` crate](Cargo.toml) provides
[`Poly1305::new`, `update`, `finalize` and `authenticate`](src/lib.rs).
Use a fresh 32-byte one-time key for each message. Finalization
consumes the stream and returns a 16-byte tag. The AEAD profile derives
the required one-time key as specified by RFC 8439.

Tests cover RFC reduction and all two-chunk splits of the known
vector. The [proof and replay guide](../../spec/README.md) describes
the extracted Rust constructor, streaming update and finalizer
and the receiver's separate comparison and key-lifetime obligations.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-poly1305
```

## 繁體中文

每則訊息須使用不同的 32 位元組一次性金鑰。可逐段更新，最後消耗
狀態並產生 16 位元組標籤。[來源證明](../../spec/README.md) 涵蓋
初始化、串流輸入和標籤輸出，驗證標籤屬於上層協定。
