import AbcSponge

public enum AbcParallelHash128 {
    public static func digest(message: [UInt8], blockSize: Int,
                              custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.parallelhash(.bits128, xof: false, message: message, blockSize: blockSize, custom: custom, length: length)
    }
}
