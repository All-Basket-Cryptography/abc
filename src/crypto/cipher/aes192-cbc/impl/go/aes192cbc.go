// Package aes192cbc exposes the aes192-cbc profile.
package aes192cbc

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes192-cbc seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(2, key, context, input)
}

// Open runs the aes192-cbc open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(2, key, context, input)
}
