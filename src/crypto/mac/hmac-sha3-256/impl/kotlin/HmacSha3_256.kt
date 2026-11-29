package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HmacSha3_256 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        ExtendedCrypto.authenticate("hmac-sha3-256", key, input)
}
