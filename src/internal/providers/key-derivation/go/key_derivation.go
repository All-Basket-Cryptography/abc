// Package keyderivation implements the shared byte-aligned KDF transcripts.
package keyderivation

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"
)

const MaxOutput = 0x1fffffff

type Hash uint8

const (
	SHA256 Hash = iota
	SHA384
	SHA512
	SHA3256
)

var (
	ErrSecret  = errors.New("ABC KDF: invalid secret length")
	ErrOutput  = errors.New("ABC KDF: invalid output length")
	ErrLabel   = errors.New("ABC KDF: invalid TLS 1.3 label length")
	ErrContext = errors.New("ABC KDF: TLS 1.3 context exceeds 255 bytes")
)

func (algorithm Hash) newHash() hash.Hash {
	switch algorithm {
	case SHA256:
		return sha256.New()
	case SHA384:
		return sha512.New384()
	case SHA512:
		return sha512.New()
	case SHA3256:
		return sha3.New256()
	default:
		panic("invalid ABC KDF digest")
	}
}

func validate(secret, output []byte) error {
	if len(secret) == 0 {
		return ErrSecret
	}
	if len(output) == 0 || len(output) > MaxOutput {
		return ErrOutput
	}
	return nil
}

func blocks(state hash.Hash, prefix, suffix, info, output []byte) {
	var block [64]byte
	var counter [4]byte
	for i := uint32(1); len(output) != 0; i++ {
		binary.BigEndian.PutUint32(counter[:], i)
		state.Reset()
		state.Write(prefix)
		state.Write(counter[:])
		state.Write(suffix)
		state.Write(info)
		n := copy(output, state.Sum(block[:0]))
		output = output[n:]
	}
	clear(block[:])
}

func CounterHMAC(algorithm Hash, key, fixedInfo, output []byte) error {
	if err := validate(key, output); err != nil {
		return err
	}
	blocks(hmac.New(algorithm.newHash, key), nil, nil, fixedInfo, output)
	return nil
}

func OneStep(algorithm Hash, secret, info, output []byte) error {
	if err := validate(secret, output); err != nil {
		return err
	}
	blocks(algorithm.newHash(), nil, secret, info, output)
	return nil
}

func OneStepHMAC(algorithm Hash, secret, info, salt, output []byte) error {
	if err := validate(secret, output); err != nil {
		return err
	}
	var zeroSalt [136]byte
	if len(salt) == 0 {
		salt = zeroSalt[:algorithm.newHash().BlockSize()]
	}
	blocks(hmac.New(algorithm.newHash, salt), nil, secret, info, output)
	return nil
}

func X963(algorithm Hash, secret, sharedInfo, output []byte) error {
	if err := validate(secret, output); err != nil {
		return err
	}
	blocks(algorithm.newHash(), secret, nil, sharedInfo, output)
	return nil
}

func TLS13ExpandLabel(algorithm Hash, secret, label, context, output []byte) error {
	if err := validate(secret, output); err != nil {
		return err
	}
	width := algorithm.newHash().Size()
	if len(secret) != width {
		return ErrSecret
	}
	if len(output) > 255*width {
		return ErrOutput
	}
	if len(label) == 0 || len(label) > 249 {
		return ErrLabel
	}
	if len(context) > 255 {
		return ErrContext
	}

	var labelFrame [514]byte
	binary.BigEndian.PutUint16(labelFrame[:], uint16(len(output)))
	const prefix = "tls13 "
	labelFrame[2] = byte(len(prefix) + len(label))
	offset := 3 + copy(labelFrame[3:], prefix)
	offset += copy(labelFrame[offset:], label)
	labelFrame[offset] = byte(len(context))
	offset++
	offset += copy(labelFrame[offset:], context)
	info := labelFrame[:offset]

	state := hmac.New(algorithm.newHash, secret)
	var block [64]byte
	var counter [1]byte
	var previous []byte
	for i := byte(1); len(output) != 0; i++ {
		counter[0] = i
		state.Reset()
		state.Write(previous)
		state.Write(info)
		state.Write(counter[:])
		previous = state.Sum(block[:0])
		n := copy(output, previous)
		output = output[n:]
	}
	clear(block[:])
	return nil
}

func KMAC(strength int, key, label, context, output []byte) error {
	if err := validate(key, output); err != nil {
		return err
	}
	if len(key) < strength/8 {
		return ErrSecret
	}
	return sponge.KMAC(strength, false, key, context, label, output)
}
