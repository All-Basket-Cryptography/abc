// Package aes256cfb128 implements the fixed aes256-cfb128 profile.
package aes256cfb128

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(6, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(6, key, iv, input)
}
