// Package aes256cbccs1 implements the fixed aes256-cbc-cs1 profile.
package aes256cbccs1

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(12, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(12, key, iv, input)
}
