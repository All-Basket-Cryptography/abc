package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes256Cmac {
    private Aes256Cmac() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return AesModesProvider.seal(9, key, new byte[0], input);
    }
}
