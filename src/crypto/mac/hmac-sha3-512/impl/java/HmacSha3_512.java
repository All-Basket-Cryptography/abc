package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HmacSha3_512 {
    private HmacSha3_512() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return ExtendedCrypto.authenticate("hmac-sha3-512", key, input);
    }
}
