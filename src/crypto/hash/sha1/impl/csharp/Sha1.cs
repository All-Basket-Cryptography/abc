using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class Sha1
{
    public static byte[] Digest(ReadOnlySpan<byte> input)
        => InteropProvider.Run(1, ReadOnlySpan<byte>.Empty, input, ReadOnlySpan<byte>.Empty, 0, 0);
}
