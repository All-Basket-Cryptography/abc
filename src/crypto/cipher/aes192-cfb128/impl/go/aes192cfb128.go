// Package aes192cfb128 implements the fixed aes192-cfb128 profile.
package aes192cfb128

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(5, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(5, key, iv, input)
}
