using System;
using System.Collections.Generic;
using Abc.Cryptography.Internal.Sponge;

namespace Abc.Cryptography.Algorithms;

public static class TupleHashXof256
{
    public static byte[] Digest(IReadOnlyList<byte[]> tuple, ReadOnlySpan<byte> custom, int length) =>
        SpongeProfiles.TupleHash(136, tuple, custom, length, xof: true);
}
