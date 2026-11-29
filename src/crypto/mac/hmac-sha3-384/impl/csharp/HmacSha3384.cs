using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha3384
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
        => InteropProvider.Run(12, key, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
