"""Generate the shared public AES-CCM and AES-192-GCM replay corpus."""
import argparse
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

PROFILES = {"aes192-gcm": 24, "aes128-ccm": 16, "aes192-ccm": 24, "aes256-ccm": 32}
GCM_EMPTY_TAG = "cd33b28ac773f74ba00ed1f312572435"


def data(size, seed):
    return bytes((index * 13 + seed) % 251 for index in range(size))


def ccm_reference(key, nonce, aad, plaintext):
    """One-shot SP 800-38C formatting reference with q=3 and a full tag."""
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    header = bytes([0x3a | (0x40 if aad else 0)]) + nonce + len(plaintext).to_bytes(3, "big")
    state = encryptor.update(header)

    def absorb(section):
        nonlocal state
        for offset in range(0, len(section), 16):
            block = section[offset:offset + 16].ljust(16, b"\x00")
            state = encryptor.update(bytes(x ^ y for x, y in zip(state, block, strict=True)))

    if aad:
        encoded = len(aad).to_bytes(2, "big") if len(aad) < 0xff00 else b"\xff\xfe" + len(aad).to_bytes(4, "big")
        absorb(encoded + aad)
    absorb(plaintext)

    def counter(index):
        return encryptor.update(b"\x02" + nonce + index.to_bytes(3, "big"))

    body = bytearray()
    for offset in range(0, len(plaintext), 16):
        block = plaintext[offset:offset + 16]
        body.extend(x ^ y for x, y in zip(block, counter(offset // 16 + 1)))
    body.extend(x ^ y for x, y in zip(state, counter(0), strict=True))
    encryptor.finalize()
    return bytes(body)


def vectors():
    result = [
        "# profile|operation|key|nonce|aad|input|expected",
        "# Public fixture. ! denotes authentication failure with no plaintext.",
    ]

    def line(profile, operation, key, nonce, aad, message, expected):
        result.append("|".join([profile, operation, *(x.hex() for x in (key, nonce, aad, message)),
                               "!" if expected is None else expected.hex()]))

    for profile, width in PROFILES.items():
        cases = ((bytes(width), bytes(12), b"", b""), *(
            (data(width, 5 + index), data(12, 21 + index), data(header, 35), data(length, 49))
            for index, (header, length) in enumerate(
                [(15, 0), (0, 1), (1, 15), (16, 16), (17, 17), (32, 48), (31, 257)]
            )
        ))
        for key, nonce, aad, message in cases:
            provider = AESGCM(key) if profile.endswith("gcm") else AESCCM(key, tag_length=16)
            packet = provider.encrypt(nonce, message, aad)
            if not len(aad) and not len(message) and profile == "aes192-gcm" and packet.hex() != GCM_EMPTY_TAG:
                raise ValueError("The NIST AES-192-GCM known answer did not match")
            if profile.endswith("ccm") and ccm_reference(key, nonce, aad, message) != packet:
                raise ValueError("CCM formatting reference and AESCCM disagree")
            wrong_tag = packet[:-1] + bytes([packet[-1] ^ 1])
            try:
                provider.decrypt(nonce, wrong_tag, aad)
            except InvalidTag:
                pass
            else:
                raise ValueError("Reference accepted an incorrect tag")
            line(profile, "seal", key, nonce, aad, message, packet)
            line(profile, "open", key, nonce, aad, packet, message)
            line(profile, "open", key, nonce, aad, wrong_tag, None)
        key, nonce, aad, message = cases[-1]
        provider = AESGCM(key) if profile.endswith("gcm") else AESCCM(key, tag_length=16)
        packet = provider.encrypt(nonce, message, aad)
        line(profile, "open", key, nonce, aad[:-1], packet, None)
        line(profile, "open", key, bytes([nonce[0] ^ 0x80]) + nonce[1:], aad, packet, None)
    return "\n".join(result) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("vectors.txt"))
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        checker = Path(__file__).parent / "python/check.py"
        subprocess.run([sys.executable, "-B", str(checker), str(args.output)], check=True)
        return
    content = vectors().encode("ascii")
    args.output.write_bytes(content)
    print(f"{sum(not row.startswith(b'#') for row in content.splitlines())} AES AEAD vectors")


if __name__ == "__main__":
    main()
