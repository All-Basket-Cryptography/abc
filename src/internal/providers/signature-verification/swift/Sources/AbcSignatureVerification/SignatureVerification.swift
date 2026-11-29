import CAbcSignatureVerification

public enum SignatureVerification {
    public static func verify(
        profile: Int32, publicKey: [UInt8], message: [UInt8], signature: [UInt8]
    ) -> Bool {
        publicKey.withUnsafeBufferPointer { key in
            message.withUnsafeBufferPointer { input in
                signature.withUnsafeBufferPointer { signed in
                    abc_signature_verification_verify(
                        profile,
                        abc_signature_verification_input(data: key.baseAddress, len: key.count),
                        abc_signature_verification_input(data: input.baseAddress, len: input.count),
                        abc_signature_verification_input(data: signed.baseAddress, len: signed.count)
                    ) == 1
                }
            }
        }
    }
}
