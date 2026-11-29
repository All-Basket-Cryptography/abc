using System;
using Abc.Cryptography.Internal.Interop;

namespace Abc.Cryptography.Algorithms;

public static class Pbkdf2HmacSha1
{
    public static byte[] Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, int length)
        => InteropProvider.Run(17, password, salt, ReadOnlySpan<byte>.Empty, unchecked((ulong)iterations), length);
}
