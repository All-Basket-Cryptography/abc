using System;
using Abc.Cryptography.Internal.AesModeExtensions;

namespace Abc.Cryptography.Algorithms;

public static class Aes128Cfb128
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input)
        => AesModeExtensionsProvider.Seal(4, key, iv, input);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input)
        => AesModeExtensionsProvider.Open(4, key, iv, input);
}
