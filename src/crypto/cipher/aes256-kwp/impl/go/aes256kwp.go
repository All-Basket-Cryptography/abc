// Package aes256kwp exposes the aes256-kwp profile.
package aes256kwp

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-kwp seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(18, key, context, input)
}

// Open runs the aes256-kwp open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(18, key, context, input)
}
