package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HmacSha384 {
    private HmacSha384() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return ExtendedCrypto.authenticate("hmac-sha384", key, input);
    }
}
