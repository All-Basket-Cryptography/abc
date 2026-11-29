package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa2048Pkcs1Sha256 {
    private Rsa2048Pkcs1Sha256() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(1, publicKey, message, signature);
    }
}
