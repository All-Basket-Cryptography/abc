// Package hkdfsha3256 exposes the hkdf-sha3-256 byte-oriented profile.
package hkdfsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Derive executes the hkdf-sha3-256 profile with its fixed parameters.
func Derive(ikm []byte, salt []byte, info []byte, length int) ([]byte, error) {
    return interop.Run(18, ikm, salt, info, 0, length)
}
