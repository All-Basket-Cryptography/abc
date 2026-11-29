using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class TotpSha256
{
    public static byte[] Generate(ReadOnlySpan<byte> key, ulong unixSeconds, int digits)
        => InteropProvider.Run(15, key, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, unixSeconds, digits);
}
