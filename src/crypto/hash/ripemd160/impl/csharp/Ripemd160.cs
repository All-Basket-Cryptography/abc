using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class Ripemd160
{
    public static byte[] Digest(ReadOnlySpan<byte> input)
        => InteropProvider.Run(3, ReadOnlySpan<byte>.Empty, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
