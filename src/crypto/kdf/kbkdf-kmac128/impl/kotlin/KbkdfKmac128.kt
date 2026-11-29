package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object KbkdfKmac128 {
    fun derive(key: ByteArray, label: ByteArray, context: ByteArray, length: Int): ByteArray =
        KeyDerivation.kmac(128, key, label, context, length)
}
