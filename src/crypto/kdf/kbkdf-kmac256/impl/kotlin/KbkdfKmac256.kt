package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object KbkdfKmac256 {
    fun derive(key: ByteArray, label: ByteArray, context: ByteArray, length: Int): ByteArray =
        KeyDerivation.kmac(256, key, label, context, length)
}
