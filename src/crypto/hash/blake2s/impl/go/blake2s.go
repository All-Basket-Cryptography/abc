// Package blake2s implements sequential, unkeyed BLAKE2s-256.
package blake2s

import (
	"encoding/binary"
	"math/bits"
)

// Size is the digest length in bytes.
const Size = 32

// Digest returns the full digest of data.
func Digest(data []byte) ([]byte, error) {
	output := blake2s256(data)
	return output[:], nil
}

// RFC 7693 parameters for BLAKE2s with sequential unkeyed hashing.
var blake2sIV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var blake2sSigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

func blake2sMix(v *[16]uint32, a, b, c, d int, x, y uint32) {
	v[a] += v[b] + x
	v[d] = bits.RotateLeft32(v[d]^v[a], -16)
	v[c] += v[d]
	v[b] = bits.RotateLeft32(v[b]^v[c], -12)
	v[a] += v[b] + y
	v[d] = bits.RotateLeft32(v[d]^v[a], -8)
	v[c] += v[d]
	v[b] = bits.RotateLeft32(v[b]^v[c], -7)
}

func blake2sCompress(h *[8]uint32, block []byte, count uint64, final bool) {
	var message, state [16]uint32
	for i := range message {
		message[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	copy(state[:8], h[:])
	copy(state[8:], blake2sIV[:])
	state[12] ^= uint32(count)
	state[13] ^= uint32(count >> 32)
	if final {
		state[14] = ^state[14]
	}

	for _, s := range blake2sSigma {
		blake2sMix(&state, 0, 4, 8, 12, message[s[0]], message[s[1]])
		blake2sMix(&state, 1, 5, 9, 13, message[s[2]], message[s[3]])
		blake2sMix(&state, 2, 6, 10, 14, message[s[4]], message[s[5]])
		blake2sMix(&state, 3, 7, 11, 15, message[s[6]], message[s[7]])
		blake2sMix(&state, 0, 5, 10, 15, message[s[8]], message[s[9]])
		blake2sMix(&state, 1, 6, 11, 12, message[s[10]], message[s[11]])
		blake2sMix(&state, 2, 7, 8, 13, message[s[12]], message[s[13]])
		blake2sMix(&state, 3, 4, 9, 14, message[s[14]], message[s[15]])
	}
	for i := range h {
		h[i] ^= state[i] ^ state[i+8]
	}
}

func blake2s256(data []byte) [32]byte {
	h := blake2sIV
	h[0] ^= 0x01010020
	var count uint64
	for len(data) > 64 {
		count += 64
		blake2sCompress(&h, data[:64], count, false)
		data = data[64:]
	}
	var tail [64]byte
	copy(tail[:], data)
	blake2sCompress(&h, tail[:], count+uint64(len(data)), true)
	var digest [32]byte
	for i, word := range h {
		binary.LittleEndian.PutUint32(digest[i*4:], word)
	}
	return digest
}
