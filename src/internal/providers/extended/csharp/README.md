# C# extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import the static class for the algorithm you use from
`Abc.Cryptography.Algorithms`, such as `Sha384` or `Aes128Gcm`.
The .NET 10 [project](Abc.Cryptography.Extended.csproj) compiles these
classes into one library alongside its provider adapter. It pins
BouncyCastle.Cryptography 2.7.0 for digest, HMAC and KDF with
[locked restore inputs](packages.lock.json). AES uses the platform
provider selected by .NET's `Aes` and `AesGcm` classes.
The conformance path pins the .NET SDK at 10.0.404. [NuGet artifact pin](../../csharp/provider.toml) · [.NET authenticated encryption](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm?view=net-10.0)

| Operation | C# API |
| --- | --- |
| Hash and XOF | `Sha384.Digest` takes raw bytes. `Blake2s.Digest` returns an unkeyed 32-byte digest. `Shake128.Digest` takes a nonnegative output length, including zero. |
| MAC and KDF | `HmacSha384.Authenticate` returns a full tag. `HkdfSha384.Derive` accepts an output length from zero through 255 times the digest size. `Pbkdf2HmacSha384.Derive` accepts positive iterations and 1 through `int.MaxValue / 8` output bytes. |
| AES block | `EncryptBlock` and `DecryptBlock` operate on exactly 16 bytes. Keys are 16 bytes for AES-128 and 24 bytes for AES-192. |
| AES-128-GCM | `Seal` takes a 16-byte key and a 12-byte nonce and returns ciphertext followed by a 16-byte tag. `Open` returns a new plaintext buffer after authentication or `null` for an invalid or absent tag. |

Inputs are raw byte arrays. Keep KDF resource limits in the application.
Allocate a unique nonce for each seal under a key and use the single-block
AES primitives only inside a specified construction. For an offline replay
set `ABC_BC_NUGET` to the pinned provider archive and `ABC_DOTNET` to the SDK
executable if it is outside PATH. Run from the repository root.

```sh
python -B src/internal/providers/extended/csharp/check.py
```

The checker verifies the pinned package, restores dependencies from a local
feed and builds the library and consumer separately. The consumer runs the
vectors and rejection cases through the algorithm classes. Use `--profile ID`
to select one profile. [Shared C# provider adapter](ExtendedCrypto.cs) · [SHA-384 source](../../../../crypto/hash/sha384/impl/csharp/Sha384.cs) · [Shared vectors](../vectors.txt)
