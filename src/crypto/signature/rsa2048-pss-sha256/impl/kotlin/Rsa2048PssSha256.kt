package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.signatureverification.VerificationProvider

object Rsa2048PssSha256 {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        VerificationProvider.verify(4, publicKey, message, signature)
}
