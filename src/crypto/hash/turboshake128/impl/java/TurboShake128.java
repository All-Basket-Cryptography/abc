package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.SpongeProfiles;

public final class TurboShake128 {
    private TurboShake128() {}

    public static byte[] digest(byte[] message, int domain, int length) {
        return SpongeProfiles.turboShake(168, message, domain, length);
    }
}
