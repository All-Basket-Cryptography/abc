// Package rsa2048psssha512 exposes public verification for rsa2048-pss-sha512.
package rsa2048psssha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(6, publicKey, message, signature)
}
