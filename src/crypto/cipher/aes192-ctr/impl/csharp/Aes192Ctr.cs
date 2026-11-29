using System;
using Abc.Cryptography.Internal.AesModes;

namespace Abc.Cryptography.Algorithms;

public static class Aes192Ctr
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Seal(5, key, context, input);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Open(5, key, context, input);
}
