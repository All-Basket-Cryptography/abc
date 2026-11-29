// Package aes128cfb128 implements the fixed aes128-cfb128 profile.
package aes128cfb128

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Seal(key, iv, input []byte) ([]byte, error) {
	return modes.Seal(4, key, iv, input)
}

func Open(key, iv, input []byte) ([]byte, error) {
	return modes.Open(4, key, iv, input)
}
