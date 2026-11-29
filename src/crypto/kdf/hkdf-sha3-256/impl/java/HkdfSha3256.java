package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HkdfSha3256 {
    private HkdfSha3256() {}

    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int length) {
        return InteropProvider.run(18, ikm, salt, info, 0, length);
    }
}
