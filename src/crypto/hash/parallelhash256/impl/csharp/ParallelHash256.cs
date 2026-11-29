using System;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class ParallelHash256
{
    public static byte[] Digest(ReadOnlySpan<byte> message, int blockSize, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.ParallelHash(136, message, blockSize, custom, length, xof: false);
}
