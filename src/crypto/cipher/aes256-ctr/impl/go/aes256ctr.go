// Package aes256ctr exposes the aes256-ctr profile.
package aes256ctr

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-ctr seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(6, key, context, input)
}

// Open runs the aes256-ctr open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(6, key, context, input)
}
