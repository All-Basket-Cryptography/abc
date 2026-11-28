# Deterministic ECDSA P-256/SHA-256 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [繁體中文](#繁體中文)

This [standalone Cargo crate](Cargo.toml) delegates P-256, SHA-256 and
RFC 6979 signing to the locked RustCrypto `p256` 0.14.0 provider.
The [Rust API](src/lib.rs) accepts a 32-byte private scalar,
returns a SEC 1 public point or fixed-width 64-byte `r || s` signature,
and verifies compressed or uncompressed SEC 1 keys. Signing preserves
the RFC 6979 S representative.

The [specification guide](../../spec/README.md) reproduces vectors,
negative cases and independent OpenSSL verification. Complete API and
provider source refinement, compiled leakage and key erasure remain open.

Run from the repository root with Rust 1.92.0. The offline command uses a Cargo cache populated with the locked dependencies.

```sh
cargo +1.92.0 test --locked --offline --manifest-path src/crypto/signature/ecdsa-p256-sha256/impl/rust/Cargo.toml
```

## 繁體中文

獨立 Cargo 套件鎖定 RustCrypto 提供者。輸出採 SEC 1 公鑰與固定
64 位元組 `r || s` 簽章。若協定採 DER 或要求 low-S，請在協定邊界
依規則處理。[規格指南](../../spec/README.md) 提供向量及 OpenSSL 複核。
