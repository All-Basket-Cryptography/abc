package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object HkdfSha512 {
    fun derive(inputKeyMaterial: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        ExtendedCrypto.hkdf("hkdf-sha512", inputKeyMaterial, salt, info, length)
}
