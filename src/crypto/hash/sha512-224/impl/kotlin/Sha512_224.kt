package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha512_224 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha512-224", input)
}
