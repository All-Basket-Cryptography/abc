// Package aes128siv exposes the aes128-siv profile.
package aes128siv

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-siv seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(10, key, context, input)
}

// Open runs the aes128-siv open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(10, key, context, input)
}
