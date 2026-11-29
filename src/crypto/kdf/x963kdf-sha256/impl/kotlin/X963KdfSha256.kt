package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object X963KdfSha256 {
    fun derive(secret: ByteArray, info: ByteArray, length: Int): ByteArray =
        KeyDerivation.x963(KeyDerivation.Hash.SHA256, secret, info, length)
}
