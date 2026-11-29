// Package hkdfsha3512 exposes the hkdf-sha3-512 byte-oriented profile.
package hkdfsha3512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Derive executes the hkdf-sha3-512 profile with its fixed parameters.
func Derive(ikm []byte, salt []byte, info []byte, length int) ([]byte, error) {
    return interop.Run(19, ikm, salt, info, 0, length)
}
