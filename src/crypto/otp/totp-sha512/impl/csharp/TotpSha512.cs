using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class TotpSha512
{
    public static byte[] Generate(ReadOnlySpan<byte> key, ulong unixSeconds, int digits)
        => InteropProvider.Run(16, key, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, unixSeconds, digits);
}
