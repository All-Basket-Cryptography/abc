import AbcSponge

public enum AbcAsconHash256 {
    public static func digest(message: [UInt8]) -> [UInt8] {
        AbcSponge.asconHash256(message)
    }
}
