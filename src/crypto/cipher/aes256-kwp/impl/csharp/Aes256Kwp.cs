using System;
using Abc.Cryptography.Internal.AesModes;

namespace Abc.Cryptography.Algorithms;

public static class Aes256Kwp
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Seal(18, key, context, input);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input)
        => AesModesProvider.Open(18, key, context, input);
}
