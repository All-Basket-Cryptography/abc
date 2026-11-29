using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class AsconXof128
{
    public static byte[] Digest(ReadOnlySpan<byte> message, int length) =>
        Ascon.Xof128(message, length);
}
