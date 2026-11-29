package portfolio

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes128-ccm/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes192-ccm/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes192-gcm/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes256-ccm/impl/go"
)

func TestSharedVectors(t *testing.T) {
	path := os.Getenv("ABC_AES_AEAD_FIXTURE")
	if path == "" {
		_, source, _, _ := runtime.Caller(0)
		path = filepath.Join(filepath.Dir(source), "../../../../src/internal/providers/aes-aead/vectors.txt")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	type operation func(key, nonce, aad, input []byte) ([]byte, error)
	operations := map[string]map[string]operation{
		"aes192-gcm": {"seal": aes192gcm.Seal, "open": aes192gcm.Open},
		"aes128-ccm": {"seal": aes128ccm.Seal, "open": aes128ccm.Open},
		"aes192-ccm": {"seal": aes192ccm.Seal, "open": aes192ccm.Open},
		"aes256-ccm": {"seal": aes256ccm.Seal, "open": aes256ccm.Open},
	}
	counts := make(map[string]int)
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
		profile := fields[0]
		decode := func(index int) []byte {
			data, err := hex.DecodeString(fields[index])
			if err != nil {
				t.Fatalf("vector %d, field %d: %v", line, index, err)
			}
			return data
		}
		key, nonce, aad, input := decode(2), decode(3), decode(4), decode(5)
		original := bytes.Clone(input)

		call := operations[profile][fields[1]]
		if call == nil {
			t.Fatalf("vector %d: unexpected operation %s/%s", line, profile, fields[1])
		}
		output, err := call(key, nonce, aad, input)
		if fields[6] == "!" {
			if fields[1] != "open" || !errors.Is(err, aes128ccm.ErrAuthentication) || output != nil {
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
	for _, profile := range []string{"aes192-gcm", "aes128-ccm", "aes192-ccm", "aes256-ccm"} {
		count := counts[profile]
		if count == 0 {
			t.Fatalf("no vectors for %s", profile)
		}
		t.Logf("%s: %d", profile, count)
		total += count
	}
	t.Logf("passed %d vectors", total)
}
