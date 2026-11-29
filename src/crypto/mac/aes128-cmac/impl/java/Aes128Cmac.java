package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes128Cmac {
    private Aes128Cmac() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return AesModesProvider.seal(7, key, new byte[0], input);
    }
}
