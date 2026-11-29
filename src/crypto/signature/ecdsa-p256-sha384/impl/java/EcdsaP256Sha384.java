package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class EcdsaP256Sha384 {
    private EcdsaP256Sha384() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(20, publicKey, message, signature);
    }
}
