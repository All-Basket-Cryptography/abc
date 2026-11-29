// Package rsa2048pkcs1sha512 exposes public verification for rsa2048-pkcs1-sha512.
package rsa2048pkcs1sha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(3, publicKey, message, signature)
}
