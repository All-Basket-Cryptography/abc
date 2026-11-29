// Package aes128cmac exposes the aes128-cmac profile.
package aes128cmac

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Authenticate runs the aes128-cmac authenticate operation.
func Authenticate(key, input []byte) ([]byte, error) {
	return aesmodes.Seal(7, key, nil, input)
}
