// Package aes256siv exposes the aes256-siv profile.
package aes256siv

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-siv seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(12, key, context, input)
}

// Open runs the aes256-siv open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(12, key, context, input)
}
