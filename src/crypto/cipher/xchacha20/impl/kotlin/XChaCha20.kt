package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.xchacha.kotlin.XChaCha

object XChaCha20 {
    fun xor(key: ByteArray, nonce: ByteArray, counter: UInt, input: ByteArray): ByteArray =
        XChaCha.xor(key, nonce, counter, input)
}
