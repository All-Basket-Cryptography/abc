import AbcSignatureVerification

public enum EcdsaP521Sha512 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 18, publicKey: publicKey, message: message, signature: signature)
    }
}
