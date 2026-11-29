// Package rsa3072psssha256 exposes public verification for rsa3072-pss-sha256.
package rsa3072psssha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(10, publicKey, message, signature)
}
