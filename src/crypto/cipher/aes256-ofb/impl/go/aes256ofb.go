// Package aes256ofb implements the fixed aes256-ofb profile.
package aes256ofb

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(9, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(9, key, iv, input)
}
