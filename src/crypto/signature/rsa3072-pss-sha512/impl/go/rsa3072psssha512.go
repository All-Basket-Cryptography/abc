// Package rsa3072psssha512 exposes public verification for rsa3072-pss-sha512.
package rsa3072psssha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(12, publicKey, message, signature)
}
