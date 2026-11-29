// Package aes192cbccs3 implements the fixed aes192-cbc-cs3 profile.
package aes192cbccs3

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(17, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(17, key, iv, input)
}
