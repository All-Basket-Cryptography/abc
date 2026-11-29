package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class EcdsaP384Sha256 {
    private EcdsaP384Sha256() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(15, publicKey, message, signature);
    }
}
