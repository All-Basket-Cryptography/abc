package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class Sm3 {
    private Sm3() {}

    public static byte[] digest(byte[] input) {
        return InteropProvider.run(2, new byte[0], input, new byte[0], 0, 0);
    }
}
