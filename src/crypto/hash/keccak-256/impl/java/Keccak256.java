package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class Keccak256 {
    private Keccak256() {}

    public static byte[] digest(byte[] input) {
        return InteropProvider.run(4, new byte[0], input, new byte[0], 0, 0);
    }
}
