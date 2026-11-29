// Package aes192cfb8 implements the fixed aes192-cfb8 profile.
package aes192cfb8

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(2, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(2, key, iv, input)
}
