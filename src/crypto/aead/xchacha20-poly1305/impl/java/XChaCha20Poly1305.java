package org.allbasket.abc.algorithms;

import org.allbasket.abc.xchacha.XChaCha;

public final class XChaCha20Poly1305 {
    private XChaCha20Poly1305() {}

    public static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        return XChaCha.seal(key, nonce, aad, plaintext);
    }

    public static byte[] open(byte[] key, byte[] nonce, byte[] aad, byte[] packet) {
        return XChaCha.open(key, nonce, aad, packet);
    }
}
