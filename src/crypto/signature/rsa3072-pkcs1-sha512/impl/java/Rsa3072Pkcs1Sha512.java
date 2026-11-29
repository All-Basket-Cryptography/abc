package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa3072Pkcs1Sha512 {
    private Rsa3072Pkcs1Sha512() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(9, publicKey, message, signature);
    }
}
