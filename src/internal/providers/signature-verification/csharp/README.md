# C# signature verification

[Provider guide](../README.md) · [Signature SDKs](../../../../crypto/signature/README.md)

The algorithm directories expose individual classes in
`Abc.Cryptography.Algorithms`. Their `Verify(publicKey, message, signature)`
methods accept `ReadOnlySpan<byte>` inputs and return a boolean.

The SDK builds on .NET 10 with Bouncy Castle .NET 2.7.0. It reconstructs the
complete DER block for RSA PKCS #1 v1.5 and uses Bouncy Castle for that
public primitive and ECDSA. RSA-PSS uses the .NET platform verifier,
whose PSS mode selects a digest-size salt and the same digest for MGF1.
The SDK fixes the encoding of every supported public key and signature.
[RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) · [.NET RSA](https://learn.microsoft.com/dotnet/api/system.security.cryptography.rsa) · [Bouncy Castle .NET API](https://www.bouncycastle.org/documentation/documentation-c/)

From the repository root, compile the project and run the independent .NET
consumer. `ABC_BC_NUGET` can point to a local copy of the pinned NuGet package.

```sh
python -B src/internal/providers/signature-verification/csharp/check.py
python -B src/internal/providers/signature-verification/csharp/check.py --bench
```

Benchmark timing includes the complete .NET SDK call, with signed messages
of 16, 256 and 4,096 bytes from the [public corpus](../vectors.txt).
