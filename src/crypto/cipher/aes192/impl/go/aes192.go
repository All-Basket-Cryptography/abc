// Package aes192 exposes the aes192 profile for Go.
package aes192

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

const (
	KeySize   = 24
	BlockSize = 16
)

// ErrLength reports an invalid key or block length.
var ErrLength = extended.ErrLength

// Encrypt encrypts one AES block.
func Encrypt(key, input []byte) ([]byte, error) {
	return extended.Block(extended.AES192, key, input, false)
}

// Decrypt decrypts one AES block.
func Decrypt(key, input []byte) ([]byte, error) {
	return extended.Block(extended.AES192, key, input, true)
}
