using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class Keccak256
{
    public static byte[] Digest(ReadOnlySpan<byte> input)
        => InteropProvider.Run(4, ReadOnlySpan<byte>.Empty, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
