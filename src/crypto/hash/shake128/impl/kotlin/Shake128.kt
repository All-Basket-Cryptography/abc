package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Shake128 {
    fun digest(input: ByteArray, length: Int): ByteArray =
        ExtendedCrypto.shake128(input, length)
}
