// Package aes256gmac implements the fixed aes256-gmac profile.
package aes256gmac

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Authenticate(key, nonce, aad []byte) ([]byte, error) {
	return modes.Authenticate(21, key, nonce, aad)
}

func Verify(key, nonce, aad, tag []byte) bool {
	return modes.Verify(21, key, nonce, aad, tag)
}
