// Package sponge implements the shared byte-aligned sponge transcripts.
package sponge

import (
	"encoding/binary"
	"errors"
	"math/bits"

	keccak "github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-p1600/impl/go"
)

var (
	ErrLength    = errors.New("ABC sponge: invalid length")
	ErrBlockSize = errors.New("ABC sponge: block size must be positive")
	ErrDomain    = errors.New("ABC sponge: domain must be in 1 through 127")
)

type sponge struct {
	lanes   [25]uint64
	block   [168]byte
	rate    int
	used    int
	reduced bool
}

func newSponge(strength int, reduced bool) sponge {
	return sponge{rate: 200 - strength/4, reduced: reduced}
}

func (s *sponge) permute() {
	if s.reduced {
		keccak.Permute12(&s.lanes)
	} else {
		keccak.Permute(&s.lanes)
	}
}

func (s *sponge) absorb(block []byte) {
	for i := 0; i < s.rate/8; i++ {
		s.lanes[i] ^= binary.LittleEndian.Uint64(block[8*i:])
	}
	s.permute()
}

func (s *sponge) write(input []byte) {
	if s.used != 0 {
		n := copy(s.block[s.used:s.rate], input)
		s.used += n
		if s.used < s.rate {
			return
		}
		s.absorb(s.block[:])
		input = input[n:]
	}
	for len(input) >= s.rate {
		s.absorb(input)
		input = input[s.rate:]
	}
	s.used = copy(s.block[:], input)
}

func (s *sponge) finish(domain byte, output []byte) {
	clear(s.block[s.used:s.rate])
	s.block[s.used] = domain
	s.block[s.rate-1] |= 0x80
	s.absorb(s.block[:])
	for len(output) > 0 {
		n := min(len(output), s.rate)
		for i := 0; i < (n+7)/8; i++ {
			binary.LittleEndian.PutUint64(s.block[8*i:], s.lanes[i])
		}
		copy(output[:n], s.block[:n])
		output = output[n:]
		if len(output) > 0 {
			s.permute()
		}
	}
}

func (s *sponge) left(value uint64) {
	var buf [9]byte
	n := max(1, (bits.Len64(value)+7)/8)
	binary.BigEndian.PutUint64(buf[1:], value)
	buf[8-n] = byte(n)
	s.write(buf[8-n:])
}

func (s *sponge) right(value uint64, kt bool) {
	var buf [9]byte
	n := (bits.Len64(value) + 7) / 8
	if !kt {
		n = max(1, n)
	}
	binary.BigEndian.PutUint64(buf[:8], value)
	buf[8] = byte(n)
	s.write(buf[8-n:])
}

func fitsBits(value []byte) bool { return uint64(len(value)) <= ^uint64(0)/8 }

func (s *sponge) encodeString(value []byte) {
	s.left(uint64(len(value)) * 8)
	s.write(value)
}

func (s *sponge) align() {
	if s.used != 0 {
		var zeros [168]byte
		s.write(zeros[:s.rate-s.used])
	}
}

func (s *sponge) custom(name, custom []byte) {
	s.left(uint64(s.rate))
	s.encodeString(name)
	s.encodeString(custom)
	s.align()
}

func (s *sponge) lengthSuffix(output []byte, xof bool) {
	var length uint64
	if !xof {
		length = uint64(len(output)) * 8
	}
	s.right(length, false)
}

// CShake implements the SP 800-185 customizable XOF.
func CShake(strength int, message, name, custom, output []byte) error {
	if !fitsBits(name) || !fitsBits(custom) {
		return ErrLength
	}
	node := newSponge(strength, false)
	domain := byte(0x1f)
	if len(name) != 0 || len(custom) != 0 {
		node.custom(name, custom)
		domain = 0x04
	}
	node.write(message)
	node.finish(domain, output)
	return nil
}

// KMAC implements the fixed-output and XOF SP 800-185 MAC transcripts.
func KMAC(strength int, xof bool, key, message, custom, output []byte) error {
	if !fitsBits(key) || !fitsBits(custom) || !xof && !fitsBits(output) {
		return ErrLength
	}
	node := newSponge(strength, false)
	node.custom([]byte("KMAC"), custom)
	node.left(uint64(node.rate))
	node.encodeString(key)
	node.align()
	node.write(message)
	node.lengthSuffix(output, xof)
	node.finish(0x04, output)
	return nil
}

// TupleHash hashes an ordered tuple with per-element bit-length encoding.
func TupleHash(strength int, xof bool, tuple [][]byte, custom, output []byte) error {
	if !fitsBits(custom) || !xof && !fitsBits(output) {
		return ErrLength
	}
	node := newSponge(strength, false)
	node.custom([]byte("TupleHash"), custom)
	for _, item := range tuple {
		if !fitsBits(item) {
			return ErrLength
		}
		node.encodeString(item)
	}
	node.lengthSuffix(output, xof)
	node.finish(0x04, output)
	return nil
}

// ParallelHash hashes bounded chunks before absorbing the full chaining values.
func ParallelHash(strength int, xof bool, message []byte, blockSize int, custom, output []byte) error {
	if blockSize <= 0 {
		return ErrBlockSize
	}
	if !fitsBits(custom) || !xof && !fitsBits(output) {
		return ErrLength
	}
	root := newSponge(strength, false)
	root.custom([]byte("ParallelHash"), custom)
	root.left(uint64(blockSize))
	var count uint64
	var cv [64]byte
	for len(message) > 0 {
		n := min(len(message), blockSize)
		leaf := newSponge(strength, false)
		leaf.write(message[:n])
		leaf.finish(0x1f, cv[:strength/4])
		root.write(cv[:strength/4])
		message = message[n:]
		count++
	}
	root.right(count, false)
	root.lengthSuffix(output, xof)
	root.finish(0x04, output)
	return nil
}

// TurboShake applies the RFC 9861 reduced-round XOF with an explicit domain.
func TurboShake(strength int, message []byte, domain byte, output []byte) error {
	if domain == 0 || domain > 0x7f {
		return ErrDomain
	}
	if len(output) == 0 {
		return ErrLength
	}
	node := newSponge(strength, true)
	node.write(message)
	node.finish(domain, output)
	return nil
}

func (s *sponge) writeParts(parts *[3][]byte, limit int) {
	for i, part := range parts {
		n := min(len(part), limit)
		s.write(part[:n])
		parts[i] = part[n:]
		limit -= n
		if limit == 0 {
			break
		}
	}
}

func hasRemaining(parts *[3][]byte) bool {
	return len(parts[0]) != 0 || len(parts[1]) != 0 || len(parts[2]) != 0
}

// KT applies the RFC 9861 tree mode without copying the logical input.
func KT(strength int, message, custom, output []byte) error {
	if len(output) == 0 {
		return ErrLength
	}
	var length [9]byte
	value := uint64(len(custom))
	width := (bits.Len64(value) + 7) / 8
	binary.BigEndian.PutUint64(length[:8], value)
	length[8] = byte(width)
	parts := [3][]byte{message, custom, length[8-width:]}

	const chunk = 8192
	root := newSponge(strength, true)
	root.writeParts(&parts, chunk)
	if !hasRemaining(&parts) {
		root.finish(0x07, output)
		return nil
	}
	root.write([]byte{3, 0, 0, 0, 0, 0, 0, 0})
	var count uint64
	var cv [64]byte
	for hasRemaining(&parts) {
		leaf := newSponge(strength, true)
		leaf.writeParts(&parts, chunk)
		leaf.finish(0x0b, cv[:strength/4])
		root.write(cv[:strength/4])
		count++
	}
	root.right(count, true)
	root.write([]byte{0xff, 0xff})
	root.finish(0x06, output)
	return nil
}

func asconPermute(state *[5]uint64) {
	x0, x1, x2, x3, x4 := state[0], state[1], state[2], state[3], state[4]
	for constant := uint64(0xf0); constant >= 0x4b; constant -= 0x0f {
		x2 ^= constant
		x0 ^= x4
		x4 ^= x3
		x2 ^= x1
		t0, t1, t2, t3, t4 := x0^x2&^x1, x1^x3&^x2, x2^x4&^x3, x3^x0&^x4, x4^x1&^x0
		t1 ^= t0
		t0 ^= t4
		t3 ^= t2
		t2 = ^t2
		x0 = t0 ^ bits.RotateLeft64(t0, -19) ^ bits.RotateLeft64(t0, -28)
		x1 = t1 ^ bits.RotateLeft64(t1, -61) ^ bits.RotateLeft64(t1, -39)
		x2 = t2 ^ bits.RotateLeft64(t2, -1) ^ bits.RotateLeft64(t2, -6)
		x3 = t3 ^ bits.RotateLeft64(t3, -10) ^ bits.RotateLeft64(t3, -17)
		x4 = t4 ^ bits.RotateLeft64(t4, -7) ^ bits.RotateLeft64(t4, -41)
	}
	*state = [5]uint64{x0, x1, x2, x3, x4}
}

func ascon(state [5]uint64, message, output []byte) {
	for len(message) >= 8 {
		state[0] ^= binary.LittleEndian.Uint64(message)
		asconPermute(&state)
		message = message[8:]
	}
	var tail [8]byte
	copy(tail[:], message)
	tail[len(message)] = 1
	state[0] ^= binary.LittleEndian.Uint64(tail[:])
	asconPermute(&state)
	for len(output) > 8 {
		binary.LittleEndian.PutUint64(output, state[0])
		asconPermute(&state)
		output = output[8:]
	}
	binary.LittleEndian.PutUint64(tail[:], state[0])
	copy(output, tail[:])
}

// AsconHash returns the SP 800-232 Ascon-Hash256 digest.
func AsconHash(message []byte) (output [32]byte) {
	// SP 800-232 Table 12 gives the state after initialization.
	initial := [5]uint64{0x9b1e5494e934d681, 0x4bc3a01e333751d2,
		0xae65396c6b34b81a, 0x3c7fd4a4d56a4db3, 0x1a5c464906c5976d}
	ascon(initial, message, output[:])
	return output
}

// AsconXOF writes the SP 800-232 Ascon-XOF128 output.
func AsconXOF(message, output []byte) error {
	if len(output) == 0 {
		return ErrLength
	}
	initial := [5]uint64{0xda82ce768d9447eb, 0xcc7ce6c75f1ef969,
		0xe7508fd780085631, 0x0ee0ea53416b58cc, 0xe0547524db6f0bde}
	ascon(initial, message, output)
	return nil
}
