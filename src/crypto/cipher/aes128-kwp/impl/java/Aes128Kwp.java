package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes128Kwp {
    private Aes128Kwp() {}

    public static byte[] seal(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.seal(16, key, context, input);
    }

    public static byte[] open(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.open(16, key, context, input);
    }
}
