// Package aes128xts exposes the aes128-xts profile.
package aes128xts

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go"

// Seal runs the aes128-xts seal operation.
func Seal(key, context, input []byte) ([]byte, error) {
	return aesmodes.Seal(19, key, context, input)
}

// Open runs the aes128-xts open operation.
func Open(key, context, input []byte) ([]byte, error) {
	return aesmodes.Open(19, key, context, input)
}
