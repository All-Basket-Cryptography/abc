package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodeextensions.AesModeExtensionsProvider

object Aes192CbcCs2 {
    fun seal(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.seal(14, key, iv, input)

    fun open(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        AesModeExtensionsProvider.open(14, key, iv, input)
}
