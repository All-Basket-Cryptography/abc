package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfCtrHmacSha512 {
    private KbkdfCtrHmacSha512() {}

    public static byte[] derive(byte[] key, byte[] fixedInfo, int length) {
        return KeyDerivation.counterHmac(KeyDerivation.Hash.SHA512, key, fixedInfo, length);
    }
}
