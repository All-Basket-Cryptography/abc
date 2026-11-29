package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class CShake256 {
    private CShake256() {}

    public static byte[] digest(byte[] message, byte[] name, byte[] custom, int length) {
        return SpongeProfiles.cshake(136, message, name, custom, length);
    }
}
