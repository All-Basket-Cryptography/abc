# AES authenticated encryption in Rust

[Provider index](../README.md) · [Lean model](spec/README.md) · [Shared vectors](../vectors.txt)

The `abc-aes-aead` library exposes `Profile` variants for AES-192-GCM and
AES-128/192/256-CCM. Call `seal(key, nonce, aad, plaintext)` to obtain
`ciphertext || tag`. Call `open(key, nonce, aad, packet)` with the same
associated data to obtain an owned plaintext buffer. Authentication
failure returns `Error::AuthenticationFailed`. The input packet is
borrowed and the private plaintext scratch is cleared on error. Every
encryption under the same key requires a unique nonce.

| Parameter | AES-192-GCM | AES-CCM |
| --- | --- | --- |
| Key bytes | 24 | 16, 24, or 32, chosen by profile |
| Nonce bytes | 12 | 12 |
| Tag bytes | 16 | 16 |
| Maximum one-shot payload bytes | 2,147,483,631 | 16,777,215 |
| Maximum associated data bytes | 2,147,483,647 | 2,147,483,647 |

RustCrypto's locked `aes` 0.9.3 provides the AES blocks. GCM uses the
locked `aes-gcm` 0.11.1 provider. ABC's CCM code builds the length and
counter blocks, CBC-MAC transcript, and CTR transform. It compares the
entire calculated tag with `subtle` 2.6.1. The provider selects its own
hardware or portable cipher backend. Compiled target leakage and provider
key erasure require separate evidence.
[NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) ·
[RustCrypto AES-GCM](https://docs.rs/aes-gcm/0.11.1/aes_gcm/)

Use the following commands from the repository root on Windows.

```powershell
. .\tools\build\abc-env.ps1
cargo +1.92.0 test --release --locked --offline --manifest-path src/crypto/providers/aes-aead/rust/Cargo.toml
cargo +1.92.0 run --release --locked --offline --manifest-path src/crypto/providers/aes-aead/rust/Cargo.toml --bin abc-aes-aead-kat -- src/crypto/providers/aes-aead/vectors.txt
```

The unit tests check length guards, changed ciphertext, AAD and tag
rejection, and independent OpenSSL results immediately below and at the
CCM AAD encoding threshold of 65,280 bytes. The KAT command exercises
all profiles across the shared packet and rejection vectors. Append a
profile ID to replay its rows only.

## 繁體中文

此 Rust 函式庫提供 AES-192-GCM 與三種金鑰長度的 AES-CCM。所有
方案都使用 12 位元組 nonce 及完整 16 位元組認證標籤。輸出格式是
密文後接標籤。解密錯誤會明確回傳認證失敗，呼叫端輸入維持借用，
失敗時清除函式庫的私有明文緩衝區。同一把金鑰每次加密都必須使用
唯一 nonce。依上方命令可重跑參數、拒絕及相容性測試。
