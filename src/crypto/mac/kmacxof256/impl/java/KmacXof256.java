package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class KmacXof256 {
    private KmacXof256() {}

    public static byte[] authenticate(byte[] key, byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kmac(136, key, message, custom, length, true);
    }
}
