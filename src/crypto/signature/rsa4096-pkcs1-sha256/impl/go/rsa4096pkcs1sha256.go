// Package rsa4096pkcs1sha256 exposes public verification for rsa4096-pkcs1-sha256.
package rsa4096pkcs1sha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(13, publicKey, message, signature)
}
