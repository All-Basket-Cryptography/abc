using System;
using Core = Abc.Cryptography.XChaCha.XChaCha;

namespace Abc.Cryptography.Algorithms;

public static class XChaCha20
{
    public static byte[] Xor(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter, ReadOnlySpan<byte> input) =>
        Core.Xor(key, nonce, counter, input);
}
