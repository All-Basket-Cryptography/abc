package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes256CbcCs1 {
    private Aes256CbcCs1() {}

    public static byte[] seal(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.seal(12, key, iv, input);
    }

    public static byte[] open(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.open(12, key, iv, input);
    }
}
