package org.allbasket.abc.algorithms;

import org.allbasket.abc.xchacha.XChaCha;

public final class XChaCha20 {
    private XChaCha20() {}

    public static byte[] xor(byte[] key, byte[] nonce, long counter, byte[] input) {
        return XChaCha.xor(key, nonce, counter, input);
    }
}
