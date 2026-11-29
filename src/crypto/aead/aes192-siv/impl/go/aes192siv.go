// Package aes192siv exposes the aes192-siv profile.
package aes192siv

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes192-siv seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(11, key, context, input)
}

// Open runs the aes192-siv open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(11, key, context, input)
}
