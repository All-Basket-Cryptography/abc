package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object TurboShake256 {
    fun digest(message: ByteArray, domain: Int, length: Int): ByteArray =
        SpongeProfiles.turboShake(136, message, domain, length)
}
