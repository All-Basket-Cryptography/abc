// Package aes128ctr exposes the aes128-ctr profile.
package aes128ctr

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-ctr seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(4, key, context, input)
}

// Open runs the aes128-ctr open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(4, key, context, input)
}
