package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepSha3_256 {
    private OneStepSha3_256() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.oneStep(KeyDerivation.Hash.SHA3_256, secret, info, length);
    }
}
