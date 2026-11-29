package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class EcdsaSecp256k1Sha256 {
    private EcdsaSecp256k1Sha256() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(19, publicKey, message, signature);
    }
}
