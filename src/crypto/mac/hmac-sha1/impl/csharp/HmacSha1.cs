using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha1
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
        => InteropProvider.Run(5, key, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
