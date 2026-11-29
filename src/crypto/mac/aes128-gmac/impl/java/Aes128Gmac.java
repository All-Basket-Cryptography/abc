package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider;

public final class Aes128Gmac {
    private Aes128Gmac() {}

    public static byte[] authenticate(byte[] key, byte[] nonce, byte[] aad) {
        return AesModeExtensionsProvider.authenticate(19, key, nonce, aad);
    }

    public static boolean verify(byte[] key, byte[] nonce, byte[] aad, byte[] tag) {
        return AesModeExtensionsProvider.verify(19, key, nonce, aad, tag);
    }
}
