package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HmacSha512 {
    private HmacSha512() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return ExtendedCrypto.authenticate("hmac-sha512", key, input);
    }
}
