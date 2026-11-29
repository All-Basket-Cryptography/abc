package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepSha512 {
    private OneStepSha512() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.oneStep(KeyDerivation.Hash.SHA512, secret, info, length);
    }
}
