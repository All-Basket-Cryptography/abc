package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepHmacSha3_256 {
    private OneStepHmacSha3_256() {}

    public static byte[] derive(byte[] secret, byte[] info, byte[] salt, int length) {
        return KeyDerivation.oneStepHmac(KeyDerivation.Hash.SHA3_256, secret, info, salt, length);
    }
}
