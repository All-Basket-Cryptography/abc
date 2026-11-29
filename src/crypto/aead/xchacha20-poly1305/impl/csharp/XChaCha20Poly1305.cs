using System;
using Core = Abc.Cryptography.XChaCha.XChaCha;

namespace Abc.Cryptography.Algorithms;

public static class XChaCha20Poly1305
{
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext) =>
        Core.Seal(key, nonce, aad, plaintext);

    public static byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> packet) =>
        Core.Open(key, nonce, aad, packet);
}
