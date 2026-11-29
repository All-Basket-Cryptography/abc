package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HkdfSha384 {
    fun derive(inputKeyMaterial: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        ExtendedCrypto.hkdf("hkdf-sha384", inputKeyMaterial, salt, info, length)
}
