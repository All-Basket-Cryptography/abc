package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepHmacSha256 {
    private OneStepHmacSha256() {}

    public static byte[] derive(byte[] secret, byte[] info, byte[] salt, int length) {
        return KeyDerivation.oneStepHmac(KeyDerivation.Hash.SHA256, secret, info, salt, length);
    }
}
