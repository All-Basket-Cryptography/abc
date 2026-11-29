// Package rsa2048psssha256 exposes public verification for rsa2048-pss-sha256.
package rsa2048psssha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(4, publicKey, message, signature)
}
