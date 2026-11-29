// Package aes128gmac implements the fixed aes128-gmac profile.
package aes128gmac

import modes "github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go"

func Authenticate(key, nonce, aad []byte) ([]byte, error) {
	return modes.Authenticate(19, key, nonce, aad)
}

func Verify(key, nonce, aad, tag []byte) bool {
	return modes.Verify(19, key, nonce, aad, tag)
}
