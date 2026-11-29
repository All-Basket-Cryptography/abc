package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	aes128cbccs1 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cbc-cs1/impl/go"
	aes128cbccs2 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cbc-cs2/impl/go"
	aes128cbccs3 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cbc-cs3/impl/go"
	aes128cfb128 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cfb128/impl/go"
	aes128cfb8 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cfb8/impl/go"
	aes128ofb "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-ofb/impl/go"
	aes192cbccs1 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cbc-cs1/impl/go"
	aes192cbccs2 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cbc-cs2/impl/go"
	aes192cbccs3 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cbc-cs3/impl/go"
	aes192cfb128 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cfb128/impl/go"
	aes192cfb8 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cfb8/impl/go"
	aes192ofb "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-ofb/impl/go"
	aes256cbccs1 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cbc-cs1/impl/go"
	aes256cbccs2 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cbc-cs2/impl/go"
	aes256cbccs3 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cbc-cs3/impl/go"
	aes256cfb128 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cfb128/impl/go"
	aes256cfb8 "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cfb8/impl/go"
	aes256ofb "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-ofb/impl/go"
	aes128gmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes128-gmac/impl/go"
	aes192gmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes192-gmac/impl/go"
	aes256gmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes256-gmac/impl/go"
)

type transform = func([]byte, []byte, []byte) ([]byte, error)
type verifier = func([]byte, []byte, []byte, []byte) bool

type profile struct {
	name         string
	seal, open   transform
	authenticate transform
	verify       verifier
}

var profiles = [...]profile{
	{name: "aes128-cfb8", seal: aes128cfb8.Seal, open: aes128cfb8.Open},
	{name: "aes192-cfb8", seal: aes192cfb8.Seal, open: aes192cfb8.Open},
	{name: "aes256-cfb8", seal: aes256cfb8.Seal, open: aes256cfb8.Open},
	{name: "aes128-cfb128", seal: aes128cfb128.Seal, open: aes128cfb128.Open},
	{name: "aes192-cfb128", seal: aes192cfb128.Seal, open: aes192cfb128.Open},
	{name: "aes256-cfb128", seal: aes256cfb128.Seal, open: aes256cfb128.Open},
	{name: "aes128-ofb", seal: aes128ofb.Seal, open: aes128ofb.Open},
	{name: "aes192-ofb", seal: aes192ofb.Seal, open: aes192ofb.Open},
	{name: "aes256-ofb", seal: aes256ofb.Seal, open: aes256ofb.Open},
	{name: "aes128-cbc-cs1", seal: aes128cbccs1.Seal, open: aes128cbccs1.Open},
	{name: "aes192-cbc-cs1", seal: aes192cbccs1.Seal, open: aes192cbccs1.Open},
	{name: "aes256-cbc-cs1", seal: aes256cbccs1.Seal, open: aes256cbccs1.Open},
	{name: "aes128-cbc-cs2", seal: aes128cbccs2.Seal, open: aes128cbccs2.Open},
	{name: "aes192-cbc-cs2", seal: aes192cbccs2.Seal, open: aes192cbccs2.Open},
	{name: "aes256-cbc-cs2", seal: aes256cbccs2.Seal, open: aes256cbccs2.Open},
	{name: "aes128-cbc-cs3", seal: aes128cbccs3.Seal, open: aes128cbccs3.Open},
	{name: "aes192-cbc-cs3", seal: aes192cbccs3.Seal, open: aes192cbccs3.Open},
	{name: "aes256-cbc-cs3", seal: aes256cbccs3.Seal, open: aes256cbccs3.Open},
	{name: "aes128-gmac", authenticate: aes128gmac.Authenticate, verify: aes128gmac.Verify},
	{name: "aes192-gmac", authenticate: aes192gmac.Authenticate, verify: aes192gmac.Verify},
	{name: "aes256-gmac", authenticate: aes256gmac.Authenticate, verify: aes256gmac.Verify},
}

type fixture struct {
	key, iv, input, output []byte
	valid                  bool
}

func decode(field string) []byte {
	result, err := hex.DecodeString(field)
	if err != nil {
		panic(err)
	}
	return result
}

func assert(condition bool, message string) {
	if !condition {
		panic(message)
	}
}

func (sample fixture) check(mode profile) {
	key, iv, input := sample.key, sample.iv, sample.input
	if mode.verify != nil {
		tag, err := mode.authenticate(key, iv, input)
		if !sample.valid {
			assert(err != nil && !mode.verify(key, iv, input, make([]byte, 16)), mode.name+" admitted invalid input")
			return
		}
		assert(err == nil && bytes.Equal(tag, sample.output), mode.name+" wrong tag")
		assert(mode.verify(key, iv, input, sample.output), mode.name+" rejected correct tag")
		changed := bytes.Clone(sample.output)
		changed[0] ^= 1
		assert(!mode.verify(key, iv, input, changed), mode.name+" accepted changed tag")
		assert(!mode.verify(key, iv, input, sample.output[:15]), mode.name+" accepted short tag")
		return
	}
	sealed, err := mode.seal(key, iv, input)
	if !sample.valid {
		_, openErr := mode.open(key, iv, input)
		assert(err != nil && openErr != nil, mode.name+" admitted invalid input")
		return
	}
	assert(err == nil && bytes.Equal(sealed, sample.output), mode.name+" wrong ciphertext")
	opened, err := mode.open(key, iv, sample.output)
	assert(err == nil && bytes.Equal(opened, input), mode.name+" wrong plaintext")
}

func measure(name, operation string, size int, run func()) {
	for range 5 {
		run()
	}
	start := time.Now()
	repetitions := 0
	for {
		const batch = 100
		for range batch {
			run()
		}
		repetitions += batch
		elapsed := time.Since(start)
		if elapsed >= 5*time.Millisecond {
			fmt.Printf("%s,%s,%d,%d,%d\n", name, operation, size, repetitions, elapsed.Nanoseconds())
			return
		}
	}
}

func (sample fixture) benchmark(mode profile) {
	key, iv, input := sample.key, sample.iv, sample.input
	if mode.verify != nil {
		measure(mode.name, "authenticate", len(input), func() {
			_, err := mode.authenticate(key, iv, input)
			assert(err == nil, mode.name)
		})
		measure(mode.name, "verify", len(input), func() {
			assert(mode.verify(key, iv, input, sample.output), mode.name)
		})
		return
	}
	measure(mode.name, "seal", len(input), func() {
		_, err := mode.seal(key, iv, input)
		assert(err == nil, mode.name)
	})
	measure(mode.name, "open", len(input), func() {
		_, err := mode.open(key, iv, sample.output)
		assert(err == nil, mode.name)
	})
}

func sizes(name string) [3]int {
	if strings.Contains(name, "-cbc-cs") {
		return [3]int{17, 257, 4097}
	}
	return [3]int{16, 256, 4096}
}

func main() {
	assert(len(os.Args) >= 2, "pass the corpus path")
	file, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer file.Close()
	bench := len(os.Args) == 3 && os.Args[2] == "--bench"
	samples := make(map[[2]int]fixture)
	count := 0
	reader := bufio.NewScanner(file)
	for reader.Scan() {
		line := reader.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		assert(len(fields) == 5, "invalid vector")
		id, err := strconv.Atoi(fields[0])
		assert(err == nil && id > 0 && id <= len(profiles), "unknown profile")
		mode := profiles[id-1]
		item := fixture{key: decode(fields[1]), iv: decode(fields[2]), input: decode(fields[3]), valid: fields[4] != "-"}
		if item.valid {
			item.output = decode(fields[4])
		}
		if !bench {
			item.check(mode)
		}
		for _, size := range sizes(mode.name) {
			if slot := [2]int{id, size}; item.valid && len(item.input) == size {
				if _, collected := samples[slot]; !collected {
					samples[slot] = item
				}
			}
		}
		count++
	}
	if err := reader.Err(); err != nil {
		panic(err)
	}
	assert(len(samples) == 63, "incomplete workload matrix")
	if !bench {
		fmt.Printf("Go verified %d AES extension cases\n", count)
		return
	}
	fmt.Println("profile,operation,workload_size,repetitions,elapsed_ns")
	for index, mode := range profiles {
		for _, size := range sizes(mode.name) {
			samples[[2]int{index + 1, size}].benchmark(mode)
		}
	}
}
