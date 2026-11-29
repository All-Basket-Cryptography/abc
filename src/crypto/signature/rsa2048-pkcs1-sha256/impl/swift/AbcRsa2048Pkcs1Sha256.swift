import AbcSignatureVerification

public enum Rsa2048Pkcs1Sha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 1, publicKey: publicKey, message: message, signature: signature)
    }
}
