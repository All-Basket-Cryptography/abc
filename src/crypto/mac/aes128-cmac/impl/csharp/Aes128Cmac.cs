using System;
using Abc.Cryptography.Internal.AesModes;

namespace Abc.Cryptography.Algorithms;

public static class Aes128Cmac
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
        => AesModesProvider.Seal(7, key, ReadOnlySpan<byte>.Empty, input);
}
