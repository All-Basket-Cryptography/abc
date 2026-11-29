package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object OneStepHmacSha384 {
    fun derive(secret: ByteArray, info: ByteArray, salt: ByteArray, length: Int): ByteArray =
        KeyDerivation.oneStepHmac(KeyDerivation.Hash.SHA384, secret, info, salt, length)
}
