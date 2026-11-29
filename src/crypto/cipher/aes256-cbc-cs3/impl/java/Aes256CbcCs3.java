package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes256CbcCs3 {
    private Aes256CbcCs3() {}

    public static byte[] seal(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.seal(18, key, iv, input);
    }

    public static byte[] open(byte[] key, byte[] iv, byte[] input) {
        return AesModeExtensionsProvider.open(18, key, iv, input);
    }
}
