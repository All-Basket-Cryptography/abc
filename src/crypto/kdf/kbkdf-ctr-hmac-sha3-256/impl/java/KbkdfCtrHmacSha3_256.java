package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfCtrHmacSha3_256 {
    private KbkdfCtrHmacSha3_256() {}

    public static byte[] derive(byte[] key, byte[] fixedInfo, int length) {
        return KeyDerivation.counterHmac(KeyDerivation.Hash.SHA3_256, key, fixedInfo, length);
    }
}
