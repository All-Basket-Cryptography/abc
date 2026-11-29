import AbcSignatureVerification

public enum Rsa4096PssSha512 {
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        SignatureVerification.verify(profile: 14, publicKey: publicKey, message: message, signature: signature)
    }
}
