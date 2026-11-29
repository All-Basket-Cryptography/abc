using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class KbkdfCtrHmacSha256
{
    public static byte[] Derive(ReadOnlySpan<byte> key, ReadOnlySpan<byte> fixedInfo, int length) =>
        KeyDerivation.CounterHmac(KeyDerivation.Hash.Sha256, key, fixedInfo, length);
}
