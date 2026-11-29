package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha512_224 {
    private Sha512_224() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha512-224", input);
    }
}
