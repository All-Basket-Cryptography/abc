package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class HkdfSha384 {
    private HkdfSha384() {}

    public static byte[] derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int length) {
        return ExtendedCrypto.hkdf("hkdf-sha384", inputKeyMaterial, salt, info, length);
    }
}
