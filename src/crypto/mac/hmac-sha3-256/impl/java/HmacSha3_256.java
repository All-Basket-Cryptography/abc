package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HmacSha3_256 {
    private HmacSha3_256() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return ExtendedCrypto.authenticate("hmac-sha3-256", key, input);
    }
}
