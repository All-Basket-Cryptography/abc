using System;
using Abc.Cryptography.Internal.SignatureVerification;

namespace Abc.Cryptography.Algorithms;

public static class Rsa3072PssSha256
{
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        => VerificationProvider.Verify(10, publicKey, message, signature);
}
