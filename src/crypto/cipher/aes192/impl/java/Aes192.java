package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Aes192 {
    private Aes192() {}

    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return ExtendedCrypto.encryptBlock("aes192", key, block);
    }

    public static byte[] decryptBlock(byte[] key, byte[] block) {
        return ExtendedCrypto.decryptBlock("aes192", key, block);
    }
}
