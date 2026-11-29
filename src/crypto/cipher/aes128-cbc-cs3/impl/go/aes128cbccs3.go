// Package aes128cbccs3 implements the fixed aes128-cbc-cs3 profile.
package aes128cbccs3

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(16, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(16, key, iv, input)
}
