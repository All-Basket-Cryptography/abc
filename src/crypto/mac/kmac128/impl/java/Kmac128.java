package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class Kmac128 {
    private Kmac128() {}

    public static byte[] authenticate(byte[] key, byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kmac(168, key, message, custom, length, false);
    }
}
