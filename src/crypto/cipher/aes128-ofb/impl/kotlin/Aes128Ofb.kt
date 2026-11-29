package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider

object Aes128Ofb {
    fun seal(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.seal(7, key, iv, input)

    fun open(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.open(7, key, iv, input)
}
