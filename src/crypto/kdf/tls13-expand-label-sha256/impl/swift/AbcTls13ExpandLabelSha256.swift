import AbcKeyDerivation

public enum AbcTls13ExpandLabelSha256 {
    public static func derive(secret: [UInt8], label: [UInt8],
                              context: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.tlsLabel(.sha256, secret: secret, label: label, context: context, length: length)
    }
}
