// Package totpsha1 exposes the totp-sha1 byte-oriented profile.
package totpsha1

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Generate executes the totp-sha1 profile with its fixed parameters.
func Generate(key []byte, unixSeconds uint64, digits int) ([]byte, error) {
    return interop.Run(14, key, nil, nil, unixSeconds, digits)
}
