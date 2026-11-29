import AbcSignatureVerification

public enum EcdsaP384Sha512 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 17, publicKey: publicKey, message: message, signature: signature)
    }
}
