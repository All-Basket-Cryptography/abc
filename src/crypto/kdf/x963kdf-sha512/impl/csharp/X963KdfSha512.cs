using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class X963KdfSha512
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, int length) =>
        KeyDerivation.X963(KeyDerivation.Hash.Sha512, secret, info, length);
}
