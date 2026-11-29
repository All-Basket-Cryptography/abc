using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class OneStepSha384
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, int length) =>
        KeyDerivation.OneStep(KeyDerivation.Hash.Sha384, secret, info, length);
}
