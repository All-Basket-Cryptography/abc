package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider

object Aes128Gmac {
    fun authenticate(key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray =
        AesModeExtensionsProvider.authenticate(19, key, nonce, aad)

    fun verify(key: ByteArray, nonce: ByteArray, aad: ByteArray, tag: ByteArray): Boolean =
        AesModeExtensionsProvider.verify(19, key, nonce, aad, tag)
}
