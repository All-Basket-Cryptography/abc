package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HkdfSha512 {
    private HkdfSha512() {}

    public static byte[] derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int length) {
        return ExtendedCrypto.hkdf("hkdf-sha512", inputKeyMaterial, salt, info, length);
    }
}
