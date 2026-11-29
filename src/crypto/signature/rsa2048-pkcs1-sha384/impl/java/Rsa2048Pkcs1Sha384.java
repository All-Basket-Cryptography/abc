package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa2048Pkcs1Sha384 {
    private Rsa2048Pkcs1Sha384() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(2, publicKey, message, signature);
    }
}
