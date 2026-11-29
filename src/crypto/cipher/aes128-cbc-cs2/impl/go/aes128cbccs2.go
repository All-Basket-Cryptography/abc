// Package aes128cbccs2 implements the fixed aes128-cbc-cs2 profile.
package aes128cbccs2

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(13, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(13, key, iv, input)
}
