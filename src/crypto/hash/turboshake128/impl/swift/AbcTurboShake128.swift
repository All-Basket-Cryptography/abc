import AbcSponge

public enum AbcTurboShake128 {
    public static func digest(message: [UInt8], domain: UInt8, length: Int) throws -> [UInt8] {
        try AbcSponge.turboshake(.bits128, message: message, domain: domain, length: length)
    }
}
