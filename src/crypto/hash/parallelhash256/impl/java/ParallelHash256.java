package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class ParallelHash256 {
    private ParallelHash256() {}

    public static byte[] digest(byte[] message, int blockSize, byte[] custom, int length) {
        return SpongeProfiles.parallelHash(136, message, blockSize, custom, length, false);
    }
}
