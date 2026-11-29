// Package ecdsap521sha512 exposes public verification for ecdsa-p521-sha512.
package ecdsap521sha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(18, publicKey, message, signature)
}
