# C# interoperability profiles

[Interop profile index](../README.md) · [Shared .NET tooling](../../csharp/README.md)

The .NET 10 API exposes the algorithm classes in
`Abc.Cryptography.Algorithms`. It uses Bouncy Castle 2.7.0 for the digest
and HMAC operations and the .NET PBKDF2 API for byte-oriented
PBKDF2-HMAC-SHA1. OTP generation takes a `ulong` counter or Unix timestamp
and returns ASCII digits. The caller supplies verification and replay policy.

`ABC_BC_NUGET` can point to a local copy of the pinned NuGet package for an
offline restore. The consumer loads the separately built SDK assembly and
checks published vectors and input boundaries.

```sh
python -B src/internal/providers/interop/csharp/check.py
python -B src/internal/providers/interop/csharp/check.py --bench
```

[Bouncy Castle.Cryptography 2.7.0](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0)
