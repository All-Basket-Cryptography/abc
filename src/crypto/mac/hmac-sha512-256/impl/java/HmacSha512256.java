package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacSha512256 {
    private HmacSha512256() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(10, key, input, new byte[0], 0, 0);
    }
}
