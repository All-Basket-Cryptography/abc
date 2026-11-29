// Package aes128kw exposes the aes128-kw profile.
package aes128kw

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-kw seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(13, key, context, input)
}

// Open runs the aes128-kw open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(13, key, context, input)
}
