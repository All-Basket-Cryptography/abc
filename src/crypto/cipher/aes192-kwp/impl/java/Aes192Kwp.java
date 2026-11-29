package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes192Kwp {
    private Aes192Kwp() {}

    public static byte[] seal(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.seal(17, key, context, input);
    }

    public static byte[] open(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.open(17, key, context, input);
    }
}
