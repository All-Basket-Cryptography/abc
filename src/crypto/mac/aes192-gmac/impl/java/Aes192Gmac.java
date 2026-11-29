package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes192Gmac {
    private Aes192Gmac() {}

    public static byte[] authenticate(byte[] key, byte[] nonce, byte[] aad) {
        return AesModeExtensionsProvider.authenticate(20, key, nonce, aad);
    }

    public static boolean verify(byte[] key, byte[] nonce, byte[] aad, byte[] tag) {
        return AesModeExtensionsProvider.verify(20, key, nonce, aad, tag);
    }
}
