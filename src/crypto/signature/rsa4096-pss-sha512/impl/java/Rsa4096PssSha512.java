package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.signatureverification.VerificationProvider;

public final class Rsa4096PssSha512 {
    private Rsa4096PssSha512() {}

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return VerificationProvider.verify(14, publicKey, message, signature);
    }
}
