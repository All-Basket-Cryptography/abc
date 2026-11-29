package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class ParallelHashXof128 {
    private ParallelHashXof128() {}

    public static byte[] digest(byte[] message, int blockSize, byte[] custom, int length) {
        return SpongeProfiles.parallelHash(168, message, blockSize, custom, length, true);
    }
}
