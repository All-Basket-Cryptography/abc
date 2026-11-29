package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.sponge.Ascon;

public final class AsconHash256 {
    private AsconHash256() {}

    public static byte[] digest(byte[] message) {
        return Ascon.hash256(message);
    }
}
