using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class HotpSha1
{
    public static byte[] Generate(ReadOnlySpan<byte> key, ulong counter, int digits)
        => InteropProvider.Run(13, key, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, counter, digits);
}
