// Package aes192cmac exposes the aes192-cmac profile.
package aes192cmac

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Authenticate runs the aes192-cmac authenticate operation.
func Authenticate(key, input []byte) ([]byte, error) {
	return aesmodes.Seal(8, key, nil, input)
}
