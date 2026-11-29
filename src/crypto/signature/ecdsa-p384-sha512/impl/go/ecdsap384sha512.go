// Package ecdsap384sha512 exposes public verification for ecdsa-p384-sha512.
package ecdsap384sha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(17, publicKey, message, signature)
}
