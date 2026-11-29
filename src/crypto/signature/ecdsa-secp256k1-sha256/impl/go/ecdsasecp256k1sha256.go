// Package ecdsasecp256k1sha256 exposes public verification for ecdsa-secp256k1-sha256.
package ecdsasecp256k1sha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(19, publicKey, message, signature)
}
