// Package rsa3072psssha384 exposes public verification for rsa3072-pss-sha384.
package rsa3072psssha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(11, publicKey, message, signature)
}
