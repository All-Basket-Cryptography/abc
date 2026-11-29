package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Blake2s {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("blake2s", input)
}
