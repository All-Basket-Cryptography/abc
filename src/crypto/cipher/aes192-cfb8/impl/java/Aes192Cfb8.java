package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes192Cfb8 {
    private Aes192Cfb8() {}

    public static byte[] seal(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.seal(2, key, iv, input);
    }

    public static byte[] open(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.open(2, key, iv, input);
    }
}
