package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepHmacSha512 {
    private OneStepHmacSha512() {}

    public static byte[] derive(byte[] secret, byte[] info, byte[] salt, int length) {
        return KeyDerivation.oneStepHmac(KeyDerivation.Hash.SHA512, secret, info, salt, length);
    }
}
