package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class X963KdfSha3_256 {
    private X963KdfSha3_256() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.x963(KeyDerivation.Hash.SHA3_256, secret, info, length);
    }
}
