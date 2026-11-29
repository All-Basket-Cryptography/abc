// Package aes192ofb implements the fixed aes192-ofb profile.
package aes192ofb

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(8, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(8, key, iv, input)
}
