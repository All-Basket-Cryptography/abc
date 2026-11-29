package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HkdfSha3512 {
    private HkdfSha3512() {}

    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int length) {
        return InteropProvider.run(19, ikm, salt, info, 0, length);
    }
}
