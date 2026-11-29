package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSha3384 {
    private HmacSha3384() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(12, key, input, new byte[0], 0, 0);
    }
}
