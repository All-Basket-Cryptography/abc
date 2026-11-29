package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha224 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha224", input)
}
