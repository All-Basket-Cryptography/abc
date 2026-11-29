using System;
using Abc.Cryptography.Internal.AesModeExtensions;

namespace Abc.Cryptography.Algorithms;

public static class Aes192Gmac
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
        => AesModeExtensionsProvider.Authenticate(20, key, nonce, aad);

    public static bool Verify(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> tag)
        => AesModeExtensionsProvider.Verify(20, key, nonce, aad, tag);
}
