package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.signatureverification.VerificationProvider

object Rsa3072PssSha384 {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        VerificationProvider.verify(11, publicKey, message, signature)
}
