// Package aes128cbccs1 implements the fixed aes128-cbc-cs1 profile.
package aes128cbccs1

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(10, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(10, key, iv, input)
}
