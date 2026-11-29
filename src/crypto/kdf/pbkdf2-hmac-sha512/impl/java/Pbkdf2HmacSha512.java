package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Pbkdf2HmacSha512 {
    private Pbkdf2HmacSha512() {}

    public static byte[] derive(byte[] password, byte[] salt, int iterations, int length) {
        return ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", password, salt, iterations, length);
    }
}
