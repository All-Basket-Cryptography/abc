package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class KmacXof128 {
    private KmacXof128() {}

    public static byte[] authenticate(byte[] key, byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kmac(168, key, message, custom, length, true);
    }
}
