package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider

object Aes128Cfb128 {
    fun seal(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.seal(4, key, iv, input)

    fun open(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.open(4, key, iv, input)
}
