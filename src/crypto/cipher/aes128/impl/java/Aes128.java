package org.allbasket.abc.algorithms;

import org.allbasket.abc.extended.ExtendedCrypto;

public final class Aes128 {
    private Aes128() {}

    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return ExtendedCrypto.encryptBlock("aes128", key, block);
    }

    public static byte[] decryptBlock(byte[] key, byte[] block) {
        return ExtendedCrypto.decryptBlock("aes128", key, block);
    }
}
