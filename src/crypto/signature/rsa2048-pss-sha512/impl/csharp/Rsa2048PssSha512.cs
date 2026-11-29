using System;
using Abc.Cryptography.Internal.SignatureVerification;

namespace Abc.Cryptography.Algorithms;

public static class Rsa2048PssSha512
{
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        => VerificationProvider.Verify(6, publicKey, message, signature);
}
