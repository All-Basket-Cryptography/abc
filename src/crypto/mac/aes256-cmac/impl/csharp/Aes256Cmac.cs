using System;
using Abc.Cryptography.Internal.AesModes;

namespace Abc.Cryptography.Algorithms;

public static class Aes256Cmac
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
        => AesModesProvider.Seal(9, key, ReadOnlySpan<byte>.Empty, input);
}
