// Package hkdfsm3 exposes the hkdf-sm3 byte-oriented profile.
package hkdfsm3

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Derive executes the hkdf-sm3 profile with its fixed parameters.
func Derive(ikm []byte, salt []byte, info []byte, length int) ([]byte, error) {
    return interop.Run(20, ikm, salt, info, 0, length)
}
