// Package hotpsha1 exposes the hotp-sha1 byte-oriented profile.
package hotpsha1

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Generate executes the hotp-sha1 profile with its fixed parameters.
func Generate(key []byte, counter uint64, digits int) ([]byte, error) {
    return interop.Run(13, key, nil, nil, counter, digits)
}
