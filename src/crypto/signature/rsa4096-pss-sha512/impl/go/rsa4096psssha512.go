// Package rsa4096psssha512 exposes public verification for rsa4096-pss-sha512.
package rsa4096psssha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(14, publicKey, message, signature)
}
