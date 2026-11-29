package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class X963KdfSha512 {
    private X963KdfSha512() {}

    public static byte[] derive(byte[] secret, byte[] info, int length) {
        return KeyDerivation.x963(KeyDerivation.Hash.SHA512, secret, info, length);
    }
}
