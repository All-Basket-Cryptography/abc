package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.keyderivation.KeyDerivation;

public final class Tls13ExpandLabelSha256 {
    private Tls13ExpandLabelSha256() {}

    public static byte[] derive(byte[] secret, byte[] label, byte[] context, int length) {
        return KeyDerivation.tlsExpandLabel(KeyDerivation.Hash.SHA256, secret, label, context, length);
    }
}
