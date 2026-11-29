package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class TotpSha512 {
    private TotpSha512() {}

    public static byte[] generate(byte[] key, long unixSeconds, int digits) {
        return InteropProvider.run(16, key, new byte[0], new byte[0], unixSeconds, digits);
    }
}
