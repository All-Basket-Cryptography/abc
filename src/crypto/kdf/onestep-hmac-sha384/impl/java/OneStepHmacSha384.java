package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepHmacSha384 {
    private OneStepHmacSha384() {}

    public static byte[] derive(byte[] secret, byte[] info, byte[] salt, int length) {
        return KeyDerivation.oneStepHmac(KeyDerivation.Hash.SHA384, secret, info, salt, length);
    }
}
