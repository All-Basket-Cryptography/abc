import AbcSignatureVerification

public enum EcdsaP256Sha384 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 20, publicKey: publicKey, message: message, signature: signature)
    }
}
