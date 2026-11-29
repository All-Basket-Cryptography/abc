using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha512256
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
        => InteropProvider.Run(10, key, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
