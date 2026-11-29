package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepSha384 {
    private OneStepSha384() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.oneStep(KeyDerivation.Hash.SHA384, secret, info, length);
    }
}
