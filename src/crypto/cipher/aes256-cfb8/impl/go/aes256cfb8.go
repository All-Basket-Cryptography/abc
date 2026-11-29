// Package aes256cfb8 implements the fixed aes256-cfb8 profile.
package aes256cfb8

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(3, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(3, key, iv, input)
}
