# C# AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../README.md)

Use `Abc.Cryptography.Aead.AesAead` from the .NET 10
[project](Abc.Cryptography.Aead.csproj) with the
[locked dependencies](packages.lock.json). `Seal(profile, key, nonce, aad, plaintext)`
returns a new ciphertext-plus-tag array. `Open(profile, key, nonce, aad, packet)`
returns an authenticated plaintext array or `null` when the tag is
invalid or incomplete. Invalid lengths for the key, nonce or payload
raise `ArgumentException` or a subclass. The caller supplies a unique
12-byte nonce under each key. The tag is 16 bytes.

`AesAeadProfile.Aes192Gcm` uses the .NET platform `AesGcm` provider
and requires platform support for that API. `Aes128Ccm`, `Aes192Ccm`,
and `Aes256Ccm` use BouncyCastle.Cryptography 2.7.0. AAD is a byte array.
CCM accepts at most 16,777,215 plaintext bytes. The GCM one-shot bound is
`int.MaxValue - TagBytes`.
[.NET 10 AES-GCM](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm?view=net-10.0) ·
[NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[NuGet artifact pin](../../csharp/provider.toml)

Run from the repository root with the pinned .NET SDK 10.0.404.
Select its executable with `ABC_DOTNET` and the local pinned package
with `ABC_BC_NUGET` as needed.

```sh
python -B src/crypto/providers/aes-aead/csharp/check.py
```

The checker verifies the pinned archive, restores a separate consumer
using a local feed and runs fixture and boundary checks. It reports
the actual SDK, provider archive and input hashes.
[C# source](AesAead.cs) · [Shared vectors](../vectors.txt)

## 繁體中文

.NET 10 的 `AesAead` 支援 AES-192-GCM 與 128、192、256 位元金鑰的
AES-CCM。GCM 使用 .NET 系統提供者，CCM 使用固定版 Bouncy Castle 2.7.0。
密文後接完整的 16 位元組標籤。認證失敗時回傳 `null`。每把金鑰下
請為每次加密選擇唯一的 12 位元組 nonce。測試使用鎖定 NuGet 套件和
獨立消費端，重跑向量、拒絕錯誤的標籤，並核對輸入邊界。
