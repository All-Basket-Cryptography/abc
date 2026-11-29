package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HmacSha384 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        ExtendedCrypto.authenticate("hmac-sha384", key, input)
}
