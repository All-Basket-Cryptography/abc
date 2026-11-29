package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object OneStepSha3_256 {
    fun derive(secret: ByteArray, info: ByteArray, length: Int): ByteArray =
        KeyDerivation.oneStep(KeyDerivation.Hash.SHA3_256, secret, info, length)
}
