// Package aes192cbccs2 implements the fixed aes192-cbc-cs2 profile.
package aes192cbccs2

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(14, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(14, key, iv, input)
}
