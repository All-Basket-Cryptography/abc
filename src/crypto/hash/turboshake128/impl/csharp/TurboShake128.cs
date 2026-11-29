using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class TurboShake128
{
    public static byte[] Digest(ReadOnlySpan<byte> message, int domain, int length) =>
        SpongeProfiles.TurboShake(168, message, domain, length);
}
