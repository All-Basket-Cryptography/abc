package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class Ripemd160 {
    private Ripemd160() {}

    public static byte[] digest(byte[] input) {
        return InteropProvider.run(3, new byte[0], input, new byte[0], 0, 0);
    }
}
