package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object OneStepSha512 {
    fun derive(secret: ByteArray, info: ByteArray, length: Int): ByteArray =
        KeyDerivation.oneStep(KeyDerivation.Hash.SHA512, secret, info, length)
}
