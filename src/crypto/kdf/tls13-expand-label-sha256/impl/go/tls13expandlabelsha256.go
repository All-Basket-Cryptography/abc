// Package tls13expandlabelsha256 exposes the tls13-expand-label-sha256 derivation profile.
package tls13expandlabelsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, label, context, output []byte) error {
	return keyderivation.TLS13ExpandLabel(keyderivation.SHA256, secret, label, context, output)
}
