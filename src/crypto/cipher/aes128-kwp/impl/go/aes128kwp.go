// Package aes128kwp exposes the aes128-kwp profile.
package aes128kwp

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-kwp seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(16, key, context, input)
}

// Open runs the aes128-kwp open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(16, key, context, input)
}
