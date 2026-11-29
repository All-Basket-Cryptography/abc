// Package aes256cbc exposes the aes256-cbc profile.
package aes256cbc

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-cbc seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(3, key, context, input)
}

// Open runs the aes256-cbc open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(3, key, context, input)
}
