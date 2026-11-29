package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes192Kw {
    private Aes192Kw() {}

    public static byte[] seal(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.seal(14, key, context, input);
    }

    public static byte[] open(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.open(14, key, context, input);
    }
}
