import AbcSignatureVerification

public enum Rsa2048Pkcs1Sha384 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 2, publicKey: publicKey, message: message, signature: signature)
    }
}
