import AbcSignatureVerification

public enum Rsa3072PssSha256 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 10, publicKey: publicKey, message: message, signature: signature)
    }
}
