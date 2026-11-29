# XChaCha in C#

[Provider and vectors](../README.md)

Import `XChaCha20` or `XChaCha20Poly1305` from `Abc.Cryptography.Algorithms`. The shared .NET 10 project compiles both classes with their adapter into one library. The methods accept `ReadOnlySpan<byte>` and return owned arrays. `XChaCha20.Xor` takes a `uint` block counter and rejects requests that would wrap it. `XChaCha20Poly1305.Seal` returns ciphertext followed by the full 16-byte tag. `XChaCha20Poly1305.Open` returns authenticated plaintext or `null` for an invalid or incomplete tag. Invalid key or nonce lengths raise `ArgumentException`. [Library project](Abc.Cryptography.XChaCha.csproj) · [XChaCha20 source](../../../../crypto/cipher/xchacha20/impl/csharp/XChaCha20.cs) · [XChaCha20-Poly1305 source](../../../../crypto/aead/xchacha20-poly1305/impl/csharp/XChaCha20Poly1305.cs)

Both profiles take a 32-byte key and 24-byte nonce. Use a unique nonce per
encryption under each key and separate keys for the raw stream and AEAD.
The raw stream provides confidentiality only.

The [ABC C# ChaCha20 SDK](../../../../crypto/cipher/chacha20/impl/csharp/README.md) supplies the ChaCha stream and block primitives for raw XChaCha20. ABC derives the HChaCha20 subkey by extracting the selected words after undoing the ChaCha block addition, then clears the subkey after use. Bouncy Castle 2.7.0 supplies XChaCha20-Poly1305. ABC keeps intermediate plaintext private and clears it on authentication failure.

From the repository root, load the [Windows environment](../../../../../tools/build/README.md#windows-local-storage) on Windows and run the separately built consumer. The check enforces the pinned SDK and a locked dependency restore from a locally staged, digest-checked provider archive. `ABC_DOTNET` and `ABC_BC_NUGET` can point to existing copies.

```sh
python -B src/internal/providers/xchacha/csharp/check.py
```

See the [XChaCha profiles](../README.md) for portable limits and evidence, the [shared vectors](../vectors.txt) for exact bytes, and the [XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) for the construction and published test cases.
