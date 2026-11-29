package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSm3 {
    private HmacSm3() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(6, key, input, new byte[0], 0, 0);
    }
}
