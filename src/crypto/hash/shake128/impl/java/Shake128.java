package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Shake128 {
    private Shake128() {}

    public static byte[] digest(byte[] input, int length) {
        return ExtendedCrypto.shake128(input, length);
    }
}
