package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa4096Pkcs1Sha256 {
    private Rsa4096Pkcs1Sha256() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(13, publicKey, message, signature);
    }
}
