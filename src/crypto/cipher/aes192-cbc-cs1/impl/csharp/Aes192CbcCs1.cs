using System;
using Abc.Cryptography.Internal.AesModeExtensions;

namespace Abc.Cryptography.Algorithms;

public static class Aes192CbcCs1
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input)
        => AesModeExtensionsProvider.Seal(11, key, iv, input);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input)
        => AesModeExtensionsProvider.Open(11, key, iv, input);
}
