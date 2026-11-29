using System;
using Abc.Cryptography.Internal.AesModes;

namespace Abc.Cryptography.Algorithms;

public static class Aes256Kw
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Seal(15, key, context, input);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Open(15, key, context, input);
}
