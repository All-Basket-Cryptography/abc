// Package aes256xts exposes the aes256-xts profile.
package aes256xts

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes256-xts seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(20, key, context, input)
}

// Open runs the aes256-xts open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(20, key, context, input)
}
