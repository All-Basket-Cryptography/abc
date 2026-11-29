package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Sha512_256 {
    fun digest(input: ByteArray): ByteArray =
        ExtendedCrypto.digest("sha512-256", input)
}
