// Package aes192gmac implements the fixed aes192-gmac profile.
package aes192gmac

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Authenticate(key, nonce, aad []byte) ([]byte, error) {
	return modes.Authenticate(20, key, nonce, aad)
}

func Verify(key, nonce, aad, tag []byte) bool {
	return modes.Verify(20, key, nonce, aad, tag)
}
