package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfCtrHmacSha384 {
    private KbkdfCtrHmacSha384() {}

    public static byte[] derive(byte[] key, byte[] fixedInfo, int length) {
        return KeyDerivation.counterHmac(KeyDerivation.Hash.SHA384, key, fixedInfo, length);
    }
}
