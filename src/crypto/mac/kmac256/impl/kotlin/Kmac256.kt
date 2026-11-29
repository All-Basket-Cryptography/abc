package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object Kmac256 {
    fun authenticate(key: ByteArray, message: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.kmac(136, key, message, custom, length, xof = false)
}
