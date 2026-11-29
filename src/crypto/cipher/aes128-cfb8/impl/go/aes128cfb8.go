// Package aes128cfb8 implements the fixed aes128-cfb8 profile.
package aes128cfb8

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(1, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(1, key, iv, input)
}
