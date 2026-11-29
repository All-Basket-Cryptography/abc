// Package aes256cmac exposes the aes256-cmac profile.
package aes256cmac

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Authenticate runs the aes256-cmac authenticate operation.
func Authenticate(key, input []byte) ([]byte, error) {
	return aesmodes.Seal(9, key, nil, input)
}
