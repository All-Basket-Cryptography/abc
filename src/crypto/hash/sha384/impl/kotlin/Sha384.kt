package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha384 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha384", input)
}
