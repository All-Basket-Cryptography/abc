package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.xchacha.kotlin.XChaCha

object XChaCha20Poly1305 {
    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray =
        XChaCha.seal(key, nonce, aad, plaintext)

    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, packet: ByteArray): ByteArray? =
        XChaCha.open(key, nonce, aad, packet)
}
