using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class Kt128
{
    public static byte[] Digest(ReadOnlySpan<byte> message, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.KangarooTwelve(168, message, custom, length);
}
