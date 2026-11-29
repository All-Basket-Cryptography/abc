// Package rsa3072pkcs1sha384 exposes public verification for rsa3072-pkcs1-sha384.
package rsa3072pkcs1sha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(8, publicKey, message, signature)
}
