using System;
using Abc.Cryptography.Internal.SignatureVerification;

namespace Abc.Cryptography.Algorithms;

public static class EcdsaSecp256k1Sha256
{
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        => VerificationProvider.Verify(19, publicKey, message, signature);
}
