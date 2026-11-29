"""Generate the interop corpus and check its published known answers."""

import argparse
from dataclasses import dataclass
import hashlib
import hmac
from importlib import import_module
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT = ROOT / "src/internal/providers/interop/vectors.txt"
HASHES = {1: "sha1", 2: "sm3", 3: "ripemd160"}
MACS = dict(enumerate((
    "sha1", "sm3", "ripemd160", "sha224", "sha512_224", "sha512_256", "sha3_224", "sha3_384",
), 5))
OTPS = {13: "sha1", 14: "sha1", 15: "sha256", 16: "sha512"}
HKDFS = {18: "sha3_256", 19: "sha3_512", 20: "sm3"}
KECCAK = import_module("src.crypto.hash.keccak-p1600.impl.python.abc_keccak_p1600").ByteSponge


@dataclass(frozen=True)
class Case:
    profile: int
    key: bytes = b""
    message: bytes = b""
    context: bytes = b""
    factor: int = 0
    size: int = 0

    def result(self) -> bytes:
        if self.profile in HASHES:
            return hashlib.new(HASHES[self.profile], self.message).digest()
        if self.profile == 4:
            sponge = KECCAK(136, 24)
            sponge.update(self.message)
            return sponge.reader(0x01).read(32)
        if self.profile in MACS:
            return hmac.digest(self.key, self.message, MACS[self.profile])
        if self.profile in OTPS:
            counter = self.factor if self.profile == 13 else self.factor // 30
            mac = hmac.digest(self.key, counter.to_bytes(8, "big"), OTPS[self.profile])
            offset = mac[-1] % 16
            number = (int.from_bytes(mac[offset:offset + 4], "big") % 2**31) % 10**self.size
            return str(number).zfill(self.size).encode("ascii")
        if self.profile == 17:
            return hashlib.pbkdf2_hmac("sha1", self.key, self.message, self.factor, self.size)
        name = HKDFS[self.profile]
        width = hashlib.new(name).digest_size
        extract = hmac.digest(self.message or bytes(width), self.key, name)
        blocks = [b""]
        for index in range(1, (self.size + width - 1) // width + 1):
            blocks.append(hmac.digest(extract, blocks[-1] + self.context + bytes([index]), name))
        return b"".join(blocks)[:self.size]

    def row(self, expected: bytes) -> str:
        return "|".join((
            str(self.profile), self.key.hex(), self.message.hex(), self.context.hex(),
            str(self.factor), str(self.size), expected.hex(),
        ))


def published_vectors():
    def known(source, case, expected_hex):
        expected = bytes.fromhex(expected_hex)
        if case.result() != expected:
            raise ValueError(f"Reference disagrees with published case {source}: {case}")
        return case.row(expected)

    digest_cases = (
        ("RFC 3174 section 7.3", Case(1, message=b"abc"),
         "a9993e364706816aba3e25717850c26c9cd0d89d"),
        ("draft-guo-ipsecme-ikev2-using-shangmi-01 appendix A.4", Case(2, message=b"abc"),
         "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
        ("RIPEMD-160 designers' test vectors", Case(3, message=b"abc"),
         "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        ("Bouncy Castle DigestTest KECCAK-256", Case(4, message=b"abc"),
         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        ("Ethereum EmptyCodeHash", Case(4),
         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
    )
    for source, case, expected in digest_cases:
        yield f"# {source}"
        yield known(source, case, expected)

    yield "# RFC 2202 section 3, cases 1 and 2"
    yield known("RFC 2202 case 1", Case(5, bytes([0x0b]) * 20, b"Hi There"),
                "b617318655057264e28bc0b6fb378c8ef146be00")
    yield known("RFC 2202 case 2", Case(5, b"Jefe", b"what do ya want for nothing?"),
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
    yield "# draft-guo-ipsecme-ikev2-using-shangmi-01 appendix A.5"
    yield known("SM3 draft A.5", Case(6, bytes.fromhex("00112233445566778899aabbccddeeff"),
                                      b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                "dc813339153491ad81477754eb3df00dbb3cc3e6a69f9cacce737db7e61342ff")
    yield "# RFC 2286 section 2, case 1"
    yield known("RFC 2286 case 1", Case(7, bytes([0x0b]) * 20, b"Hi There"),
                "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668")
    yield "# RFC 4231 section 4.2, HMAC-SHA224"
    yield known("RFC 4231 case 1", Case(8, bytes([0x0b]) * 20, b"Hi There"),
                "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22")

    yield "# RFC 4226 Appendix D, six-digit counters 0 through 9"
    secret = b"12345678901234567890"
    codes = ("755224", "287082", "359152", "969429", "338314",
             "254676", "287922", "162583", "399871", "520489")
    for counter, code in enumerate(codes):
        yield known(f"RFC 4226 counter {counter}", Case(13, secret, factor=counter, size=6),
                    code.encode("ascii").hex())

    yield "# RFC 6238 Appendix B, all three HMACs and six eight-digit Unix-time cases"
    times = (
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    )
    for timestamp, *codes in times:
        for profile, key_size, code in zip(range(14, 17), (20, 32, 64), codes, strict=True):
            key = (secret * 4)[:key_size]
            yield known(f"RFC 6238 {profile} at {timestamp}", Case(profile, key, factor=timestamp, size=8),
                        code.encode("ascii").hex())

    yield "# RFC 6070 section 2, practical-round PBKDF2-HMAC-SHA1 vectors"
    passwords = (
        (b"password", b"salt", 1, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        (b"password", b"salt", 2, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        (b"password", b"salt", 4096, 20, "4b007901b765489abead49d926f721d065a429c1"),
        (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25,
         "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
        (b"pass\x00word", b"sa\x00lt", 4096, 16, "56fa6aa75548099dcc37d7f03425e0c3"),
    )
    for password, salt, rounds, size, key in passwords:
        yield known(f"RFC 6070 rounds={rounds} size={size}", Case(17, password, salt, factor=rounds, size=size), key)


def synthetic(length, bias=0):
    return bytes((i * 29 + 7 + bias) & 255 for i in range(length))


def boundary_cases():
    for profile, boundary in ((1, 64), (2, 64), (3, 64), (4, 136)):
        for length in (0, 1, boundary - 1, boundary, boundary + 1, 2 * boundary, 4096):
            yield Case(profile, message=synthetic(length))
    for profile, name in MACS.items():
        boundary = hashlib.new(name).block_size
        for key_size, length in ((0, 0), (0, 1), (1, 0), (boundary - 1, boundary), (boundary, 1),
                                 (boundary + 1, boundary + 1), (2 * boundary, 4096)):
            yield Case(profile, synthetic(key_size, 5), synthetic(length))
    for profile in OTPS:
        for digits in range(6, 9):
            for factor in (0, 29, 30, 31, (1 << 32) + 29, (1 << 64) - 1):
                yield Case(profile, synthetic(16 if digits == 6 else 64, profile), factor=factor, size=digits)
    for size in (1, 19, 20, 21, 64):
        yield Case(17, synthetic(3), synthetic(13, 6), factor=7, size=size)
    yield Case(17, factor=1, size=20)
    for profile, name in HKDFS.items():
        width = hashlib.new(name).digest_size
        for length in (0, 1, width - 1, width, width + 1, 2 * width, 255 * width):
            yield Case(profile, synthetic(34, profile), synthetic(16), synthetic(17, 5), size=length)
        yield Case(profile, size=width)
        yield Case(profile, synthetic(42), b"", synthetic(1025), size=width + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    rows = [
        "# profile ID|key hex|input hex|context hex|factor decimal|size decimal|expected hex",
        "# OTP results encode ASCII decimal digits as hexadecimal. PBKDF2 and HKDF input is salt.",
        *published_vectors(),
        "# Reproducible boundary cases generated by tools.compatibility.portfolio.interop_vectors",
        *(case.row(case.result()) for case in boundary_cases()),
    ]
    args.output.write_text("\n".join(rows) + "\n", encoding="ascii", newline="\n")
    print(f"Generated {sum(not row.startswith('#') for row in rows)} interop vectors.")


if __name__ == "__main__":
    main()
