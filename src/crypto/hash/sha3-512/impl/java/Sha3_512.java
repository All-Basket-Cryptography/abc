package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha3_512 {
    private Sha3_512() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha3-512", input);
    }
}
