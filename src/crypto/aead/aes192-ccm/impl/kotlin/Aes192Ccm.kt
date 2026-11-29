package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.aesaead.kotlin.AesAead

object Aes192Ccm {
    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray =
        AesAead.seal(AesAead.Profile.AES192_CCM, key, nonce, aad, plaintext)

    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, packet: ByteArray): ByteArray? =
        AesAead.open(AesAead.Profile.AES192_CCM, key, nonce, aad, packet)
}
