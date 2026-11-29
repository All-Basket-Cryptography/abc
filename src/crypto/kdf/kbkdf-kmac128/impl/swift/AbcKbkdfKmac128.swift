import AbcKeyDerivation

public enum AbcKbkdfKmac128 {
    public static func derive(key: [UInt8], label: [UInt8],
                              context: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.kmac(.bits128, key: key, label: label, context: context, length: length)
    }
}
