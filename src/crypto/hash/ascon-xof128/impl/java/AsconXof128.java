package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.Ascon;

public final class AsconXof128 {
    private AsconXof128() {}

    public static byte[] digest(byte[] message, int length) {
        return Ascon.xof128(message, length);
    }
}
