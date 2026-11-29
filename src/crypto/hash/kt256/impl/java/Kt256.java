package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class Kt256 {
    private Kt256() {}

    public static byte[] digest(byte[] message, byte[] custom, int length) {
        return SpongeProfiles.kangarooTwelve(136, message, custom, length);
    }
}
