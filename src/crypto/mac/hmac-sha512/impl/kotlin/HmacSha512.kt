package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HmacSha512 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        ExtendedCrypto.authenticate("hmac-sha512", key, input)
}
