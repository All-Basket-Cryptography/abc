package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha3_384 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha3-384", input)
}
