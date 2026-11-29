package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Pbkdf2HmacSha512 {
    fun derive(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray =
        ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", password, salt, iterations, length)
}
