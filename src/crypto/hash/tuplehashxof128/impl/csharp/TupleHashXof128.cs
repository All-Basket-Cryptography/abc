using System;
using System.Collections.Generic;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class TupleHashXof128
{
    public static byte[] Digest(IReadOnlyList<byte[]> tuple, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.TupleHash(168, tuple, custom, length, xof: true);
}
