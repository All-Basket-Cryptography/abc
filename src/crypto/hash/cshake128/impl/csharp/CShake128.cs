using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class CShake128
{
    public static byte[] Digest(ReadOnlySpan<byte> message, ReadOnlySpan<byte> name, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.Cshake(168, message, name, custom, length);
}
