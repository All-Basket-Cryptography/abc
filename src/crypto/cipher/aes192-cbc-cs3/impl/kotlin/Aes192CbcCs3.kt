package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider

object Aes192CbcCs3 {
    fun seal(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.seal(17, key, iv, input)

    fun open(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.open(17, key, iv, input)
}
