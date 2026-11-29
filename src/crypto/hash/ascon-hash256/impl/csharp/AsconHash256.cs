using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class AsconHash256
{
    public static byte[] Digest(ReadOnlySpan<byte> message) =>
        Ascon.Hash256(message);
}
