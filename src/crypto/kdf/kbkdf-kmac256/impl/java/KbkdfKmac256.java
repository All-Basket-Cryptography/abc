package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class KbkdfKmac256 {
    private KbkdfKmac256() {}

    public static byte[] derive(byte[] key, byte[] label, byte[] context, int length) {
        return KeyDerivation.kmac(256, key, label, context, length);
    }
}
