package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa2048Pkcs1Sha512 {
    private Rsa2048Pkcs1Sha512() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(3, publicKey, message, signature);
    }
}
