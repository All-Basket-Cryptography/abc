import AbcSponge

public enum AbcParallelHashXof256 {
    public static func digest(message: [UInt8], blockSize: Int,
                              custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.parallelhash(.bits256, xof: true, message: message, blockSize: blockSize, custom: custom, length: length)
    }
}
