package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class Kmac256 {
    private Kmac256() {}

    public static byte[] authenticate(byte[] key, byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kmac(136, key, message, custom, length, false);
    }
}
