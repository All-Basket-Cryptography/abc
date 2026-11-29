"""Generate public conformance inputs for the extended cryptography profiles."""
import argparse
import hashlib
import hmac
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HASHES = {
    "sha224": ("sha224", 64),
    "sha384": ("sha384", 128),
    "sha512-224": ("sha512_224", 128),
    "sha512-256": ("sha512_256", 128),
    "sha3-224": ("sha3_224", 144),
    "sha3-384": ("sha3_384", 104),
    "sha3-512": ("sha3_512", 72),
    "shake128": ("shake_128", 168),
    "blake2s": ("blake2s", 64),
}
MACS = {
    "hmac-sha384": ("sha384", 128),
    "hmac-sha512": ("sha512", 128),
    "hmac-sha3-256": ("sha3_256", 136),
    "hmac-sha3-512": ("sha3_512", 72),
}


def data(size, offset=0):
    return bytes((position + offset) % 251 for position in range(size))


def hkdf_reference(name, key, salt, info, length):
    width = hashlib.new(name).digest_size
    key = hmac.digest(salt or bytes(width), key, name)
    previous = b""
    result = bytearray()
    for i in range((length + width - 1) // width):
        previous = hmac.digest(key, previous + info + bytes([i + 1]), name)
        result.extend(previous)
    return bytes(result[:length])


def vectors():
    rows = [
        "# profile|op|key|input|salt|info|nonce|aad|iterations|length|expected",
        "# Published controls are described in README.md. Other outputs are public generated fixtures.",
    ]

    def row(profile, operation, expected, *, key=b"", payload=b"", salt=b"", info=b"",
            nonce=b"", aad=b"", iterations=0, length=0):
        cells = [profile, operation, *(v.hex() for v in (key, payload, salt, info, nonce, aad)),
                 str(iterations or ""), str(length or ""),
                 "!" if expected is None else expected.hex()]
        rows.append("|".join(cells))

    for profile, (name, block_size) in HASHES.items():
        inputs = (b"", b"abc", *(data(n) for n in (block_size - 1, block_size, block_size + 1, 2 * block_size + 5)))
        if profile == "shake128":
            for payload, length in zip(inputs, (32, 0, 1, 167, 168, 339), strict=True):
                result = hashlib.new(name, payload).digest(length)
                row(profile, "hash", result, payload=payload, length=length)
        else:
            for payload in inputs:
                result = hashlib.new(name, payload).digest()
                row(profile, "hash", result, payload=payload, length=len(result))

    for profile, (name, block_size) in MACS.items():
        for key, message in (
            (bytes.fromhex("0b" * 20), b"Hi There"),
            (b"", b""), (data(block_size), data(block_size, 19)), (data(block_size + 1), data(211, 37)),
        ):
            row(profile, "mac", hmac.digest(key, message, name), key=key, payload=message)

    for name, width in (("sha384", 48), ("sha512", 64)):
        for key, salt, info, length in (
            (b"", b"", b"", 0), (b"", b"", b"", width + 1),
            (data(31), data(14, 41), data(19, 85), 1),
            (data(22), data(13, 6), data(10, 16), 2 * width + 3),
            (data(32), data(15, 21), data(31, 55), 255 * width),
        ):
            row(f"hkdf-{name}", "derive", hkdf_reference(name, key, salt, info, length),
                key=key, salt=salt, info=info, length=length)
        for key, salt, iterations, length in (
            (b"password", b"salt", 1, width), (b"", b"", 2, 1),
            (b"p\x00ass\xff", b"sa\x00lt\xff", 3, 2 * width + 1),
            (data(137), data(18, 13), 1024, width + 3),
        ):
            row(f"pbkdf2-hmac-{name}", "derive",
                hashlib.pbkdf2_hmac(name, key, salt, iterations, length),
                key=key, salt=salt, iterations=iterations, length=length)

    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    for profile, width, known in (
        ("aes128", 16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("aes192", 24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
    ):
        for i, plaintext in enumerate((block, bytes(16), data(16, 151))):
            key = data(width, 23 * i)
            cipher = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            ciphertext = cipher.update(plaintext) + cipher.finalize()
            if i == 0 and ciphertext.hex() != known:
                raise ValueError(f"{profile} did not match the NIST known answer")
            row(profile, "encrypt", ciphertext, key=key, payload=plaintext)
            row(profile, "decrypt", plaintext, key=key, payload=ciphertext)

    for key, nonce, aad, plaintext in (
        (bytes(16), bytes(12), b"", b""),
        (bytes(16), bytes(12), b"", bytes(16)),
        (data(16, 11), data(12, 22), data(20, 33), data(60, 44)),
        (data(16, 80), data(12, 90), data(17, 100), data(257, 110)),
    ):
        packet = AESGCM(key).encrypt(nonce, plaintext, aad)
        row("aes128-gcm", "seal", packet, key=key, nonce=nonce, aad=aad, payload=plaintext)
        row("aes128-gcm", "open", plaintext, key=key, nonce=nonce, aad=aad, payload=packet)
        corrupted = packet[:-1] + bytes([packet[-1] ^ 0x80])
        row("aes128-gcm", "open", None, key=key, nonce=nonce, aad=aad, payload=corrupted)

    result = "\n".join(rows) + "\n"
    for known in (
        "58e2fccefa7e3061367f1d57a4e7455a",
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    ):
        if f"|{known}\n" not in result:
            raise ValueError("A published test vector changed")
    return result


def main():
    default = Path(__file__).with_name("vectors.txt")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=default)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        checker = Path(__file__).parent / "python/check.py"
        subprocess.run([sys.executable, "-B", str(checker), str(args.output)], check=True)
        return
    generated = vectors().encode("ascii")
    args.output.write_bytes(generated)
    print(f"{sum(1 for line in generated.splitlines() if not line.startswith(b'#'))} public vectors")


if __name__ == "__main__":
    main()
