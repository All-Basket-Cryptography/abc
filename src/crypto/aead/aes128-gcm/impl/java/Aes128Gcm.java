package org.allbasket.abc.algorithms;

import java.util.Optional;
import org.allbasket.abc.extended.ExtendedCrypto;

public final class Aes128Gcm {
    private Aes128Gcm() {}

    public static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        return ExtendedCrypto.seal(key, nonce, aad, plaintext);
    }

    public static Optional<byte[]> open(byte[] key, byte[] nonce, byte[] aad, byte[] packet) {
        return ExtendedCrypto.open(key, nonce, aad, packet);
    }
}
