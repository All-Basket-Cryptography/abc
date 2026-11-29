import AbcSponge

public enum AbcTurboShake256 {
    public static func digest(message: [UInt8], domain: UInt8, length: Int) throws -> [UInt8] {
        try AbcSponge.turboshake(.bits256, message: message, domain: domain, length: length)
    }
}
