import AbcSignatureVerification

public enum Rsa2048PssSha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 4, publicKey: publicKey, message: message, signature: signature)
    }
}
