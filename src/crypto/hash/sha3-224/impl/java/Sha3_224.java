package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha3_224 {
    private Sha3_224() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha3-224", input);
    }
}
