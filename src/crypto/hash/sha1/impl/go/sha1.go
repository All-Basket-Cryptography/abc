// Package sha1 exposes the sha1 byte-oriented profile.
package sha1

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Digest executes the sha1 profile with its fixed parameters.
func Digest(input []byte) ([]byte, error) {
    return interop.Run(1, nil, input, nil, 0, 0)
}
