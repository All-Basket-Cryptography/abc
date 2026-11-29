package portfolio

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/xchacha20-poly1305/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/cipher/xchacha20/impl/go"
)

func decode(t *testing.T, field string) []byte {
	t.Helper()
	data, err := hex.DecodeString(field)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFixture(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	fixture, err := os.Open(filepath.Join(filepath.Dir(source), "../../../../src/internal/providers/xchacha/vectors.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	counts := map[string]int{}
	rows := bufio.NewScanner(fixture)
	for line := 1; rows.Scan(); line++ {
		row := rows.Text()
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		fields := strings.Split(row, "|")
		if len(fields) != 8 {
			t.Fatalf("line %d: expected eight fields", line)
		}
		profile, operation := fields[0], fields[1]
		key, nonce := decode(t, fields[2]), decode(t, fields[3])
		aad, input := decode(t, fields[5]), decode(t, fields[6])
		var out []byte
		var failure error
		switch profile + "/" + operation {
		case "xchacha20/xor":
			counter, err := strconv.ParseUint(fields[4], 10, 32)
			if err != nil || len(aad) != 0 {
				t.Fatalf("line %d: invalid raw fixture metadata", line)
			}
			out, failure = xchacha20.XOR(key, nonce, uint32(counter), input)
		case "xchacha20-poly1305/seal", "xchacha20-poly1305/open":
			if fields[4] != "" {
				t.Fatalf("line %d: AEAD vector has a counter parameter", line)
			}
			if operation == "seal" {
				out, failure = xchacha20poly1305.Seal(key, nonce, aad, input)
			} else {
				out, failure = xchacha20poly1305.Open(key, nonce, aad, input)
			}
		default:
			t.Fatalf("line %d: unknown profile or operation", line)
		}
		if fields[7] == "!" {
			want := xchacha20poly1305.ErrInvalid
			if operation == "open" && len(key) == xchacha20poly1305.KeySize && len(nonce) == xchacha20poly1305.NonceSize &&
				len(input) <= xchacha20.MaxInput && len(aad) <= xchacha20.MaxInput {
				want = xchacha20poly1305.ErrAuthentication
			}
			if out != nil || !errors.Is(failure, want) {
				t.Fatalf("line %d: returned %x, %v; want only %v", line, out, failure, want)
			}
		} else if want := decode(t, fields[7]); failure != nil || !bytes.Equal(out, want) {
			t.Fatalf("line %d: returned %x, %v; want %x", line, out, failure, want)
		}
		counts[profile]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"xchacha20", "xchacha20-poly1305"} {
		if counts[profile] == 0 {
			t.Fatalf("missing vectors for %s", profile)
		}
		fmt.Printf("%s: %d\n", profile, counts[profile])
	}
	fmt.Printf("passed %d vectors\n", counts["xchacha20"]+counts["xchacha20-poly1305"])
}
