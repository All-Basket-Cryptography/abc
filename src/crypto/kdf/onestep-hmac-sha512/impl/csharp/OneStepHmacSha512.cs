using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class OneStepHmacSha512
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, ReadOnlySpan<byte> salt, int length) =>
        KeyDerivation.OneStepHmac(KeyDerivation.Hash.Sha512, secret, info, salt, length);
}
