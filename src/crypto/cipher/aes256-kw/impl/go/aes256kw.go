// Package aes256kw exposes the aes256-kw profile.
package aes256kw

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-kw seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(15, key, context, input)
}

// Open runs the aes256-kw open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(15, key, context, input)
}
