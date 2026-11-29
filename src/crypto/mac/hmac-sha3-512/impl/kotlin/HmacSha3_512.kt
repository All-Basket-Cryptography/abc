package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HmacSha3_512 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        ExtendedCrypto.authenticate("hmac-sha3-512", key, input)
}
