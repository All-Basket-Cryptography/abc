// Package ecdsap384sha384 exposes public verification for ecdsa-p384-sha384.
package ecdsap384sha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(16, publicKey, message, signature)
}
