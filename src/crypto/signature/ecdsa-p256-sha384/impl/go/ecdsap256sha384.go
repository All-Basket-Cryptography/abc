// Package ecdsap256sha384 exposes public verification for ecdsa-p256-sha384.
package ecdsap256sha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(20, publicKey, message, signature)
}
