// Package ecdsap384sha256 exposes public verification for ecdsa-p384-sha256.
package ecdsap384sha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(15, publicKey, message, signature)
}
