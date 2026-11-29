package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes128Xts {
    private Aes128Xts() {}

    public static byte[] seal(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.seal(19, key, context, input);
    }

    public static byte[] open(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.open(19, key, context, input);
    }
}
