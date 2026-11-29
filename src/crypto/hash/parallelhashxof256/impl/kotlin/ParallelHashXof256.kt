package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object ParallelHashXof256 {
    fun digest(message: ByteArray, blockSize: Int, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.parallelHash(136, message, blockSize, custom, length, xof = true)
}
