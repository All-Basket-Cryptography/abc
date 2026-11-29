package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HmacRipemd160 {
    private HmacRipemd160() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return InteropProvider.run(7, key, input, new byte[0], 0, 0);
    }
}
