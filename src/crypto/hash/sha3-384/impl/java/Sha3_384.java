package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha3_384 {
    private Sha3_384() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha3-384", input);
    }
}
