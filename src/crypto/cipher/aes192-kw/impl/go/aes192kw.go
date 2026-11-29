// Package aes192kw exposes the aes192-kw profile.
package aes192kw

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes192-kw seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(14, key, context, input)
}

// Open runs the aes192-kw open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(14, key, context, input)
}
