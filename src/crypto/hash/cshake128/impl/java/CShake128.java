package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class CShake128 {
    private CShake128() {}

    public static byte[] digest(byte[] message, byte[] name, byte[] custom, int length) {
        return SpongeProfiles.cshake(168, message, name, custom, length);
    }
}
