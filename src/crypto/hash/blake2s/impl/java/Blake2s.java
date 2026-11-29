package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Blake2s {
    private Blake2s() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("blake2s", input);
    }
}
