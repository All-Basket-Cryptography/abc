# Portable X25519 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

The [`abc-x25519` crate](Cargo.toml) implements the RFC 7748
Montgomery ladder with five radix-`2^51` limbs. Its
[`public_key` and `shared_secret`](src/lib.rs) accept fixed 32-byte
inputs. The agreement operation returns `InvalidPeer` for all-zero
results. The surrounding protocol supplies fresh private material,
peer authentication, and transcript-bound key derivation.

Rust tests cover RFC agreement and ladder iterations, coordinate aliases
and low-order rejection. The [Lean models](../../spec/README.md) prove
field and carry properties and the inversion exponent. Exact arithmetic
and ladder source refinement remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-x25519
```

## 繁體中文

可攜 Rust 以五個肢表示欄位元素並執行 Montgomery 梯形運算。API 接受固定
32 位元組材料並拒絕全零共享結果。協定須另外認證對端及導出工作金鑰。
[驗證指南](../../spec/README.md) 包含 RFC 向量、欄位界線與未完成的精化。
