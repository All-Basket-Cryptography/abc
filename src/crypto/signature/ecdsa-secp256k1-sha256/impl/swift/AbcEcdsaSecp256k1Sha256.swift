import AbcSignatureVerification

public enum EcdsaSecp256k1Sha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 19, publicKey: publicKey, message: message, signature: signature)
    }
}
