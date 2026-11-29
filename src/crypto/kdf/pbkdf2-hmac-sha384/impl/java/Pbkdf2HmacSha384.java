package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Pbkdf2HmacSha384 {
    private Pbkdf2HmacSha384() {}

    public static byte[] derive(byte[] password, byte[] salt, int iterations, int length) {
        return ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha384", password, salt, iterations, length);
    }
}
