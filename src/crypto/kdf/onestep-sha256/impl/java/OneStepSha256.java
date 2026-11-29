package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class OneStepSha256 {
    private OneStepSha256() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.oneStep(KeyDerivation.Hash.SHA256, secret, info, length);
    }
}
