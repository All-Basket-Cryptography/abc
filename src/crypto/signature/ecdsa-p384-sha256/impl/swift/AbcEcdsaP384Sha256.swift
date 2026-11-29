import AbcSignatureVerification

public enum EcdsaP384Sha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 15, publicKey: publicKey, message: message, signature: signature)
    }
}
