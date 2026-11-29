package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.signatureverification.VerificationProvider

object Rsa4096PssSha512 {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        VerificationProvider.verify(14, publicKey, message, signature)
}
