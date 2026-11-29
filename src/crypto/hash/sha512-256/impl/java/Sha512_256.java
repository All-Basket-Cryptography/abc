package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Sha512_256 {
    private Sha512_256() {}

    public static byte[] digest(byte[] input) {
        return ExtendedCrypto.digest("sha512-256", input);
    }
}
