# C# AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import `Aes192Gcm`, `Aes128Ccm`, `Aes192Ccm` or `Aes256Ccm` from
`Abc.Cryptography.Algorithms`. The shared .NET 10 project compiles these
classes and the provider adapter into one library. Each class exposes
`Seal(key, nonce, aad, plaintext)`, which returns a new ciphertext-plus-tag
array. `Open(key, nonce, aad, packet)`
returns an authenticated plaintext array or `null` when the tag is
invalid or incomplete. Invalid lengths for the key, nonce or payload
raise `ArgumentException` or a subclass. The caller supplies a unique
12-byte nonce under each key. The tag is 16 bytes. [Library project](Abc.Cryptography.Aead.csproj) · [Locked dependencies](packages.lock.json)

`Aes192Gcm` uses the .NET platform `AesGcm` provider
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
python -B src/internal/providers/aes-aead/csharp/check.py
```

The checker verifies the pinned archive, restores a separate consumer
using a local feed, and runs shared vectors and rejection cases through
the algorithm classes. [AES-192-GCM source](../../../../crypto/aead/aes192-gcm/impl/csharp/Aes192Gcm.cs) · [Shared C# provider adapter](AesAead.cs) · [Shared vectors](../vectors.txt)
