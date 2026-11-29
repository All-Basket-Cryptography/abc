package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes192Siv {
    private Aes192Siv() {}

    public static byte[] seal(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.seal(11, key, context, input);
    }

    public static byte[] open(byte[] key, byte[] context, byte[] input) {
        return AesModesProvider.open(11, key, context, input);
    }
}
