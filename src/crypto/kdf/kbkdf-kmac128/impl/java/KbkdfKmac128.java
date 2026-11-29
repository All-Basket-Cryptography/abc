package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfKmac128 {
    private KbkdfKmac128() {}

    public static byte[] derive(byte[] key, byte[] label, byte[] context, int length) {
        return KeyDerivation.kmac(128, key, label, context, length);
    }
}
