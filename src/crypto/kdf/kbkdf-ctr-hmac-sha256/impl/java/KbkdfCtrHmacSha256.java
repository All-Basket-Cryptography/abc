package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfCtrHmacSha256 {
    private KbkdfCtrHmacSha256() {}

    public static byte[] derive(byte[] key, byte[] fixedInfo, int length) {
        return KeyDerivation.counterHmac(KeyDerivation.Hash.SHA256, key, fixedInfo, length);
    }
}
