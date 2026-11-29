package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class TurboShake256 {
    private TurboShake256() {}

    public static byte[] digest(byte[] message, int domain, int length) {
        return SpongeProfiles.turboShake(136, message, domain, length);
    }
}
