using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class Kt256
{
    public static byte[] Digest(ReadOnlySpan<byte> message, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.KangarooTwelve(136, message, custom, length);
}
