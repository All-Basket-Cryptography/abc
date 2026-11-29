using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class HkdfSm3
{
    public static byte[] Derive(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length)
        => InteropProvider.Run(20, ikm, salt, info, 0, length);
}
