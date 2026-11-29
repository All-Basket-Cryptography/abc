using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class OneStepSha256
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, int length) =>
        KeyDerivation.OneStep(KeyDerivation.Hash.Sha256, secret, info, length);
}
