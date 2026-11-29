package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha224 {
    private Sha224() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha224", input);
    }
}
