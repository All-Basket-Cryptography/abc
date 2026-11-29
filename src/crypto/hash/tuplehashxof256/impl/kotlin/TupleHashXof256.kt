package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object TupleHashXof256 {
    fun digest(tuple: List<ByteArray>, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.tupleHash(136, tuple, custom, length, xof = true)
}
