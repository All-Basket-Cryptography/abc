// Package aes256ccm exposes the aes256-ccm profile for Go.
package aes256ccm

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-aead/go"

const (
	KeySize   = 32
	NonceSize = aesaead.NonceSize
	TagSize   = aesaead.TagSize
)

var (
	ErrInvalid        = aesaead.ErrInvalid
	ErrAuthentication = aesaead.ErrAuthentication
)

// Seal returns ciphertext followed by a full tag. Use a unique nonce for the key.
func Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	return aesaead.Seal(aesaead.AES256CCM, key, nonce, aad, plaintext)
}

// Open returns plaintext after verifying the complete tag.
func Open(key, nonce, aad, packet []byte) ([]byte, error) {
	return aesaead.Open(aesaead.AES256CCM, key, nonce, aad, packet)
}
