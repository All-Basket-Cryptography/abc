package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class TupleHash128 {
    private TupleHash128() {}

    public static byte[] digest(byte[][] tuple, byte[] custom, int length) {
        return SpongeProfiles.tupleHash(168, tuple, custom, length, false);
    }
}
