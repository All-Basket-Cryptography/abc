// Package aes256cbccs3 implements the fixed aes256-cbc-cs3 profile.
package aes256cbccs3

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(18, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(18, key, iv, input)
}
