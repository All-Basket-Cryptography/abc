// Package aes256cbccs2 implements the fixed aes256-cbc-cs2 profile.
package aes256cbccs2

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(15, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(15, key, iv, input)
}
