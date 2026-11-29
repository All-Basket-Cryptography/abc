package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class Tls13ExpandLabelSha384 {
    private Tls13ExpandLabelSha384() {}

    public static byte[] derive(byte[] secret, byte[] label, byte[] context, int length) {
        return KeyDerivation.tlsExpandLabel(KeyDerivation.Hash.SHA384, secret, label, context, length);
    }
}
