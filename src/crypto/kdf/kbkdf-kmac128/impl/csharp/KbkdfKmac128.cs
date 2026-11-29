using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class KbkdfKmac128
{
    public static byte[] Derive(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length) =>
        KeyDerivation.Kmac(128, key, label, context, length);
}
