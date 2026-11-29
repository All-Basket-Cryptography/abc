// Package rsa3072pkcs1sha512 exposes public verification for rsa3072-pkcs1-sha512.
package rsa3072pkcs1sha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(9, publicKey, message, signature)
}
