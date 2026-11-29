package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha3_224 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha3-224", input)
}
