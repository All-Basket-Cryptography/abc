package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.signatureverification.VerificationProvider

object EcdsaP384Sha256 {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        VerificationProvider.verify(15, publicKey, message, signature)
}
