import AbcSignatureVerification

public enum Rsa4096Pkcs1Sha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 13, publicKey: publicKey, message: message, signature: signature)
    }
}
