package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSha512224 {
    private HmacSha512224() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(9, key, input, new byte[0], 0, 0);
    }
}
