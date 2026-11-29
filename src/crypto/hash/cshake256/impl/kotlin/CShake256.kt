package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object CShake256 {
    fun digest(message: ByteArray, name: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.cshake(136, message, name, custom, length)
}
