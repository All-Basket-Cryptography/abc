package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class Kt128 {
    private Kt128() {}

    public static byte[] digest(byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kangarooTwelve(168, message, custom, length);
    }
}
