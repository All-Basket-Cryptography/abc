import AbcSignatureVerification

public enum Rsa2048PssSha384 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 5, publicKey: publicKey, message: message, signature: signature)
    }
}
