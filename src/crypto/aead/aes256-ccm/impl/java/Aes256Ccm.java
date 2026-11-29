package org.allbasket.abc.algorithms;

import java.security.GeneralSecurityException;
import java.util.Optional;
import org.allbasket.abc.aesaead.AesAead;

public final class Aes256Ccm {
    private Aes256Ccm() {}

    public static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        return AesAead.seal(AesAead.Profile.AES256_CCM, key, nonce, aad, plaintext);
    }

    public static Optional<byte[]> open(byte[] key, byte[] nonce, byte[] aad, byte[] packet)
            throws GeneralSecurityException {
        return AesAead.open(AesAead.Profile.AES256_CCM, key, nonce, aad, packet);
    }
}
