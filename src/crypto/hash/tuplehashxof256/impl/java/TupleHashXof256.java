package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class TupleHashXof256 {
    private TupleHashXof256() {}

    public static byte[] digest(byte[][] tuple, byte[] custom, int length) {
        return SpongeProfiles.tupleHash(136, tuple, custom, length, true);
    }
}
