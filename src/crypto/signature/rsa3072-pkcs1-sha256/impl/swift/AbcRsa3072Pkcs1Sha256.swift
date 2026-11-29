import AbcSignatureVerification

public enum Rsa3072Pkcs1Sha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 7, publicKey: publicKey, message: message, signature: signature)
    }
}
