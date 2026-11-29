package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSha224 {
    private HmacSha224() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(8, key, input, new byte[0], 0, 0);
    }
}
