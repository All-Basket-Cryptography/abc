package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSha1 {
    private HmacSha1() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(5, key, input, new byte[0], 0, 0);
    }
}
