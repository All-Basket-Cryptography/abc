// Package aes128ofb implements the fixed aes128-ofb profile.
package aes128ofb

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(7, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(7, key, iv, input)
}
