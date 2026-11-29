// Package aes128cbc exposes the aes128-cbc profile.
package aes128cbc

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-cbc seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(1, key, context, input)
}

// Open runs the aes128-cbc open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(1, key, context, input)
}
