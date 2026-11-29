// Package signatureverification dispatches to public signature verifiers.
package signatureverification

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"math"
	"math/big"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Verify accepts the fixed wire format of the requested profile.
func Verify(profile int, publicKey, message, signature []byte) bool {
	if len(message) > math.MaxInt32 {
		return false
	}
	if profile >= 1 && profile <= 14 {
		return verifyRSA(profile, publicKey, message, signature)
	}
	var curve elliptic.Curve
	var hash crypto.Hash
	switch profile {
	case 15:
		curve, hash = elliptic.P384(), crypto.SHA256
	case 16:
		curve, hash = elliptic.P384(), crypto.SHA384
	case 17:
		curve, hash = elliptic.P384(), crypto.SHA512
	case 18:
		curve, hash = elliptic.P521(), crypto.SHA512
	case 19:
		return verifySecp256k1(publicKey, message, signature)
	case 20:
		curve, hash = elliptic.P256(), crypto.SHA384
	default:
		return false
	}
	width := (curve.Params().BitSize + 7) / 8
	if len(publicKey) != 1+2*width || publicKey[0] != 4 || len(signature) != 2*width {
		return false
	}
	x, y := elliptic.Unmarshal(curve, publicKey)
	return x != nil && ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest(hash, message),
		new(big.Int).SetBytes(signature[:width]), new(big.Int).SetBytes(signature[width:]))
}

func verifyRSA(profile int, modulus, message, signature []byte) bool {
	width := 512
	switch {
	case profile <= 6:
		width = 256
	case profile <= 12:
		width = 384
	}
	if len(modulus) != width || len(signature) != width || modulus[0]&0x80 == 0 || modulus[width-1]&1 == 0 {
		return false
	}
	var hash crypto.Hash
	switch profile {
	case 1, 4, 7, 10, 13:
		hash = crypto.SHA256
	case 2, 5, 8, 11:
		hash = crypto.SHA384
	default:
		hash = crypto.SHA512
	}
	key := rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
	hashed := digest(hash, message)
	switch profile {
	case 4, 5, 6, 10, 11, 12, 14:
		return rsa.VerifyPSS(&key, hash, hashed, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	default:
		return rsa.VerifyPKCS1v15(&key, hash, hashed, signature) == nil
	}
}

func verifySecp256k1(key, message, signature []byte) bool {
	if len(key) != 65 || key[0] != 4 || len(signature) != 64 {
		return false
	}
	public, err := secp.ParsePubKey(key)
	if err != nil {
		return false
	}
	var r, s secp.ModNScalar
	if r.SetByteSlice(signature[:32]) || s.SetByteSlice(signature[32:]) || r.IsZero() || s.IsZero() {
		return false
	}
	hashed := sha256.Sum256(message)
	return secpecdsa.NewSignature(&r, &s).Verify(hashed[:], public)
}

func digest(hash crypto.Hash, message []byte) []byte {
	switch hash {
	case crypto.SHA256:
		value := sha256.Sum256(message)
		return value[:]
	case crypto.SHA384:
		value := sha512.Sum384(message)
		return value[:]
	default:
		value := sha512.Sum512(message)
		return value[:]
	}
}
