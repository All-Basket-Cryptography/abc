// Package rsa2048pkcs1sha256 exposes public verification for rsa2048-pkcs1-sha256.
package rsa2048pkcs1sha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(1, publicKey, message, signature)
}
