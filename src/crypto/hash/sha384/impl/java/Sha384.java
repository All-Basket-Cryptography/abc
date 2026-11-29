package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha384 {
    private Sha384() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha384", input);
    }
}
