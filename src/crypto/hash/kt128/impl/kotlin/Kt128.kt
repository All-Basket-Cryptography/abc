package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object Kt128 {
    fun digest(message: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.kangarooTwelve(168, message, custom, length)
}
