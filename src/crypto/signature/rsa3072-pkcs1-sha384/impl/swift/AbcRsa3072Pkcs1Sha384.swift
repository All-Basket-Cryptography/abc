import AbcSignatureVerification

public enum Rsa3072Pkcs1Sha384 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 8, publicKey: publicKey, message: message, signature: signature)
    }
}
