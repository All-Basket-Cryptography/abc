using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class CShake256
{
    public static byte[] Digest(ReadOnlySpan<byte> message, ReadOnlySpan<byte> name, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.Cshake(136, message, name, custom, length);
}
