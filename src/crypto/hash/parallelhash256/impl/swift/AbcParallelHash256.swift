import AbcSponge

public enum AbcParallelHash256 {
    public static func digest(message: [UInt8], blockSize: Int,
                              custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.parallelhash(.bits256, xof: false, message: message, blockSize: blockSize, custom: custom, length: length)
    }
}
