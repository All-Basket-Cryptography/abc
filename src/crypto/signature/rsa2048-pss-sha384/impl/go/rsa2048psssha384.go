// Package rsa2048psssha384 exposes public verification for rsa2048-pss-sha384.
package rsa2048psssha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go"

// Verify checks a signature over the supplied bytes.
func Verify(publicKey, message, signature []byte) bool {
	return signatureverification.Verify(5, publicKey, message, signature)
}
