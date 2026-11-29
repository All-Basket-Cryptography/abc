package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class Pbkdf2HmacSha1 {
    private Pbkdf2HmacSha1() {}

    public static byte[] derive(byte[] password, byte[] salt, int iterations, int length) {
        return InteropProvider.run(17, password, salt, new byte[0], iterations, length);
    }
}
