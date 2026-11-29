// Package aes192kwp exposes the aes192-kwp profile.
package aes192kwp

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes192-kwp seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(17, key, context, input)
}

// Open runs the aes192-kwp open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(17, key, context, input)
}
