package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.aesmodes.AesModesProvider;

public final class Aes192Cmac {
    private Aes192Cmac() {}

    public static byte[] authenticate(byte[] key, byte[] input) {
        return AesModesProvider.seal(8, key, new byte[0], input);
    }
}
