// Package aes192ctr exposes the aes192-ctr profile.
package aes192ctr

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes192-ctr seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(5, key, context, input)
}

// Open runs the aes192-ctr open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(5, key, context, input)
}
