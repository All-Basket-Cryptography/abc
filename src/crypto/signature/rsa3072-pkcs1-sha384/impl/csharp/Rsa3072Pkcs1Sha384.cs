using System;
using Abc.Cryptography.Internal.SignatureVerification;

namespace Abc.Cryptography.Algorithms;

public static class Rsa3072Pkcs1Sha384
{
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        => VerificationProvider.Verify(8, publicKey, message, signature);
}
