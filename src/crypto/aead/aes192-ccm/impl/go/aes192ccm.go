// Package aes192ccm exposes the aes192-ccm profile for Go.
package aes192ccm

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-aead/go"

const (
	KeySize   = 24
	NonceSize = aesaead.NonceSize
	TagSize   = aesaead.TagSize
)

var (
	ErrInvalid        = aesaead.ErrInvalid
	ErrAuthentication = aesaead.ErrAuthentication
)

// Seal returns ciphertext followed by a full tag. Use a unique nonce for the key.
func Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	return aesaead.Seal(aesaead.AES192CCM, key, nonce, aad, plaintext)
}

// Open returns plaintext after verifying the complete tag.
func Open(key, nonce, aad, packet []byte) ([]byte, error) {
	return aesaead.Open(aesaead.AES192CCM, key, nonce, aad, packet)
}
