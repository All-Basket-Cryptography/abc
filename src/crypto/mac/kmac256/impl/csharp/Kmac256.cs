using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class Kmac256
{
    public static byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.Kmac(136, key, message, custom, length, xof: false);
}
