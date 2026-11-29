package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Pbkdf2HmacSha384 {
    fun derive(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray =
        ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha384", password, salt, iterations, length)
}
