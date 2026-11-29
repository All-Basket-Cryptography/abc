package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class TupleHashXof128 {
    private TupleHashXof128() {}

    public static byte[] digest(byte[][] tuple, byte[] custom, int length) {
        return SpongeProfiles.tupleHash(168, tuple, custom, length, true);
    }
}
