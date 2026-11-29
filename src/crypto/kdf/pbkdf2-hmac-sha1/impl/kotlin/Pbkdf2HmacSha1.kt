package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object Pbkdf2HmacSha1 {
    fun derive(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray =
        InteropProvider.run(17, password, salt, byteArrayOf(), iterations.toLong(), length)
}
