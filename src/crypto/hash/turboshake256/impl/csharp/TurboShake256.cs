using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class TurboShake256
{
    public static byte[] Digest(ReadOnlySpan<byte> message, int domain, int length) =>
        SpongeProfiles.TurboShake(136, message, domain, length);
}
