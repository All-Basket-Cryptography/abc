package aesaead

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	path := os.Getenv("ABC_AES_AEAD_FIXTURE")
	if path == "" {
		path = "../vectors.txt"
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	counts := make(map[Profile]int)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for line := 1; scanner.Scan(); line++ {
		row := scanner.Text()
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		fields := strings.Split(row, "|")
		if len(fields) != 7 {
			t.Fatalf("vector %d: expected seven fields", line)
		}
		profile := Profile(fields[0])
		decode := func(index int) []byte {
			data, err := hex.DecodeString(fields[index])
			if err != nil {
				t.Fatalf("vector %d, field %d: %v", line, index, err)
			}
			return data
		}
		key, nonce, aad, input := decode(2), decode(3), decode(4), decode(5)
		original := bytes.Clone(input)

		var output []byte
		switch fields[1] {
		case "seal":
			output, err = Seal(profile, key, nonce, aad, input)
		case "open":
			output, err = Open(profile, key, nonce, aad, input)
		default:
			t.Fatalf("vector %d: unexpected operation %q", line, fields[1])
		}
		if fields[6] == "!" {
			if fields[1] != "open" || !errors.Is(err, ErrAuthentication) || output != nil {
				t.Fatalf("vector %d: expected authentication failure with no plaintext", line)
			}
		} else if err != nil || !bytes.Equal(output, decode(6)) {
			t.Fatalf("vector %d, %s %s: got %x (%v)", line, profile, fields[1], output, err)
		}
		if !bytes.Equal(original, input) {
			t.Fatalf("vector %d: operation modified input", line)
		}
		counts[profile]++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}

	total := 0
	for _, profile := range []Profile{AES192GCM, AES128CCM, AES192CCM, AES256CCM} {
		count := counts[profile]
		if count == 0 {
			t.Fatalf("no vectors for %s", profile)
		}
		t.Logf("%s: %d", profile, count)
		total += count
	}
	t.Logf("passed %d vectors", total)
}

func TestCCMAADLengthBoundary(t *testing.T) {
	key := bytes.Repeat([]byte{0x39}, 24)
	nonce := bytes.Repeat([]byte{0x81}, NonceSize)
	message := []byte("ccm AAD boundary")
	// Frozen outputs from Python cryptography's OpenSSL-backed AESCCM.
	cases := []struct {
		length int
		packet string
	}{
		{0xfeff, "f57c09fde15005b2bfa72efbaee1f9c7ecce76d7586cb7caf5f7ca0a23cbf4f8"},
		{0xff00, "f57c09fde15005b2bfa72efbaee1f9c7acccacd436b28c6118daa72cf4e82ede"},
	}
	for _, tc := range cases {
		aad := bytes.Repeat([]byte{0xa9}, tc.length)
		packet, err := Seal(AES192CCM, key, nonce, aad, message)
		if err != nil || hex.EncodeToString(packet) != tc.packet {
			t.Fatalf("AAD length %#x: %x (%v)", tc.length, packet, err)
		}
		output, err := Open(AES192CCM, key, nonce, aad, packet)
		if err != nil || !bytes.Equal(output, message) {
			t.Fatalf("AAD length %#x did not round trip: %v", tc.length, err)
		}
	}
}

func TestCCMPayloadLimit(t *testing.T) {
	key := make([]byte, 16)
	nonce := make([]byte, NonceSize)
	message := make([]byte, ccmMaximumPayload+1)
	if _, err := Seal(AES128CCM, key, nonce, nil, message); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized plaintext accepted: %v", err)
	}
	packet, err := Seal(AES128CCM, key, nonce, nil, message[:ccmMaximumPayload])
	if err != nil {
		t.Fatal(err)
	}
	output, err := Open(AES128CCM, key, nonce, nil, packet)
	if err != nil || !bytes.Equal(output, message[:ccmMaximumPayload]) {
		t.Fatalf("maximum payload did not round trip: %v", err)
	}
	packet = append(packet, 0)
	if _, err := Open(AES128CCM, key, nonce, nil, packet); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized packet accepted: %v", err)
	}
}

func TestParameterGuards(t *testing.T) {
	nonce := make([]byte, NonceSize)
	cases := []struct {
		profile Profile
		keyLen  int
	}{
		{AES192GCM, 24}, {AES128CCM, 16}, {AES192CCM, 24}, {AES256CCM, 32},
	}
	for _, tc := range cases {
		key := make([]byte, tc.keyLen)
		if _, err := Seal(tc.profile, key, nonce[:NonceSize-1], nil, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted a short nonce: %v", tc.profile, err)
		}
		if _, err := Seal(tc.profile, key[:tc.keyLen-1], nonce, nil, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted a short key: %v", tc.profile, err)
		}
		if output, err := Open(tc.profile, key, nonce, nil, make([]byte, TagSize-1)); output != nil ||
			!errors.Is(err, ErrAuthentication) {
			t.Errorf("%s accepted a short packet: %v", tc.profile, err)
		}
	}
}
