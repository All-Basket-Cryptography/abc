package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes192CbcCs2 {
    private Aes192CbcCs2() {}

    public static byte[] seal(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.seal(14, key, iv, input);
    }

    public static byte[] open(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.open(14, key, iv, input);
    }
}
