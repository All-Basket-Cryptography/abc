package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class Sha1 {
    private Sha1() {}

    public static byte[] digest(byte[] input) {
        return InteropProvider.run(1, new byte[0], input, new byte[0], 0, 0);
    }
}
