# C# extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../README.md)

Use the `Abc.Cryptography.Extended.ExtendedCrypto` static class in a .NET
10 project. The [project](Abc.Cryptography.Extended.csproj) pins
BouncyCastle.Cryptography 2.7.0 for digest, HMAC and KDF with
[locked restore inputs](packages.lock.json). AES uses the platform
provider selected by .NET's `Aes` and `AesGcm` classes.
The conformance path pins the .NET SDK at 10.0.404. [NuGet artifact pin](../../csharp/provider.toml) · [.NET authenticated encryption](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm?view=net-10.0)

| Operation | C# API |
| --- | --- |
| Hash and XOF | `Digest` takes a fixed profile and raw bytes. BLAKE2s is unkeyed with a 32-byte digest. `Shake128` takes a nonnegative output length, including zero. |
| MAC and KDF | `Authenticate` uses the exact HMAC profile and returns a full tag. `Hkdf` accepts an output length from zero through 255 times the digest size. `Pbkdf2` accepts positive iterations and 1 through `int.MaxValue / 8` output bytes. |
| AES block | `EncryptBlock` and `DecryptBlock` operate on exactly 16 bytes. Keys are 16 bytes for AES-128 and 24 bytes for AES-192. |
| AES-128-GCM | `Seal` takes a 16-byte key and a 12-byte nonce and returns ciphertext followed by a 16-byte tag. `Open` returns a new plaintext buffer after authentication or `null` for an invalid or absent tag. |

Inputs are raw byte arrays. Keep KDF resource limits in the application.
Allocate a unique nonce for each seal under a key and use the single-block
AES primitives only inside a specified construction. For an offline replay
set `ABC_BC_NUGET` to the pinned provider archive and `ABC_DOTNET` to the SDK
executable if it is outside PATH. Run from the repository root.

```sh
python -B src/crypto/providers/extended/csharp/check.py
```

The checker verifies the package hash, restores dependencies from a local
feed, and builds the library and consumer with the pinned SDK. It reports
the fixture hash and the actual provider archive identity. Use `--profile
ID` to select one profile. [C# API source](ExtendedCrypto.cs) · [Shared vectors](../vectors.txt)

## 繁體中文

C# 以 .NET 10 建置。摘要、HMAC 與金鑰衍生固定使用 Bouncy Castle 2.7.0；
AES 與 AES-GCM 使用 .NET 選定的平台提供者。AES-GCM 用 12 位元組 nonce 和完整
16 位元組標籤，認證失敗回傳 `null`。離線測試核對 NuGet 成品雜湊與套件鎖定，
再以另外編譯的消費端核對公開測試向量和輸入邊界。平台最佳化及執行時間的安全
證據需另行量測與驗證。
