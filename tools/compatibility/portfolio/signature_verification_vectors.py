"""Generate a public-only conformance corpus with newly generated, ephemeral keys."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


WYCHEPROOF_COMMIT = "65ca494727a52944c204441c860b039e6786b99b"
WYCHEPROOF_INPUTS = (
    (1, "rsa_signature_2048_sha256_test.json", (1, 2, 8, 9, 10, 13, 20)),
    (4, "rsa_pss_2048_sha256_mgf1_32_test.json", (1, 8, 62, 67, 70, 71, 72)),
    (16, "ecdsa_secp384r1_sha384_p1363_test.json", (1, 2, 4, 7, 11, 13)),
    (19, "ecdsa_secp256k1_sha256_p1363_test.json", (1, 2, 4, 7, 11, 13)),
)
BENCHMARK_SIZES = (16, 256, 4096)
STRICT_PKCS1_CASE = ("rsa_signature_2048_sha256_test.json", 8)


@dataclass(frozen=True)
class Case:
    label: str
    key: bytes
    message: bytes
    signature: bytes
    valid: bool = True


@dataclass(frozen=True)
class Profile:
    digest: type
    width: int
    pss: bool = False
    curve: type | None = None


PROFILES = (
    *(
        Profile(digest, width, pss)
        for width in (256, 384)
        for pss in (False, True)
        for digest in (hashes.SHA256, hashes.SHA384, hashes.SHA512)
    ),
    Profile(hashes.SHA256, 512),
    Profile(hashes.SHA512, 512, True),
    Profile(hashes.SHA256, 48, curve=ec.SECP384R1),
    Profile(hashes.SHA384, 48, curve=ec.SECP384R1),
    Profile(hashes.SHA512, 48, curve=ec.SECP384R1),
    Profile(hashes.SHA512, 66, curve=ec.SECP521R1),
    Profile(hashes.SHA256, 32, curve=ec.SECP256K1),
    Profile(hashes.SHA384, 32, curve=ec.SECP256R1),
)


def fixed(number, width):
    return number.to_bytes(width, "big")


def pss(digest, salt_length):
    return padding.PSS(mgf=padding.MGF1(digest), salt_length=salt_length)


def rsa_scheme(profile):
    digest = profile.digest()
    return pss(digest, digest.digest_size) if profile.pss else padding.PKCS1v15()


def validate_case(profile, case):
    """Validate the expected result with public PyCA key APIs and the profile encoding."""
    key_bytes, signature = case.key, case.signature
    width = profile.width
    try:
        if profile.curve:
            if len(key_bytes) != 1 + 2 * width or key_bytes[0] != 4 or len(signature) != 2 * width:
                raise ValueError("SEC1 or P1363 width")
            key = ec.EllipticCurvePublicKey.from_encoded_point(profile.curve(), key_bytes)
            r = int.from_bytes(signature[:width], "big")
            s = int.from_bytes(signature[width:], "big")
            key.verify(utils.encode_dss_signature(r, s), case.message, ec.ECDSA(profile.digest()))
        else:
            if (
                len(key_bytes) != width or len(signature) != width
                or not key_bytes[0] & 0x80 or not key_bytes[-1] & 1
            ):
                raise ValueError("RSA width, top or low bit")
            key = rsa.RSAPublicNumbers(65537, int.from_bytes(key_bytes, "big")).public_key()
            key.verify(signature, case.message, rsa_scheme(profile), profile.digest())
    except (InvalidSignature, ValueError):
        actual = False
    else:
        actual = True
    if actual != case.valid:
        raise ValueError(f"Unexpected reference result for {case.label}: {actual}")


def generate_cases(number, profile, private):
    public = private.public_key()
    width = profile.width
    digest = profile.digest()
    if profile.curve:
        key = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    else:
        key = fixed(public.public_numbers().n, width)

    valid = []
    for size in (0, *BENCHMARK_SIZES):
        message = hashlib.shake_256(f"ABC signature verification case {number}/{size}".encode()).digest(size)
        if profile.curve:
            r, s = utils.decode_dss_signature(private.sign(message, ec.ECDSA(digest)))
            signature = fixed(r, width) + fixed(s, width)
        else:
            signature = private.sign(message, rsa_scheme(profile), digest)
        valid.append(Case(f"valid message length {size}", key, message, signature))

    sample = valid[1]
    key, message, signature = sample.key, sample.message, sample.signature
    common = [
        Case("modified message", key, bytes([message[0] ^ 1]) + message[1:], signature, False),
        Case("modified signature", key, message, signature[:-1] + bytes([signature[-1] ^ 1]), False),
        Case("truncated signature", key, message, signature[1:], False),
        Case("truncated public key", key[1:], message, signature, False),
    ]
    if profile.curve:
        order = profile.curve().group_order
        reflected = fixed(order - int.from_bytes(signature[width:], "big"), width)
        valid.append(Case("equivalent signature on opposite side of half order", key, message, signature[:width] + reflected))
        cases = [
            Case("scalar r is zero", key, message, bytes(width) + signature[width:], False),
            Case("scalar s equals curve order", key, message, signature[:width] + fixed(order, width), False),
            Case("off-curve zero point", b"\x04" + bytes(2 * width), message, signature, False),
            Case("point at infinity", b"\x00", message, signature, False),
            Case("compressed point", public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint), message, signature, False),
        ]
    else:
        other_scheme = padding.PKCS1v15() if profile.pss else pss(digest, digest.digest_size)
        cases = [
            Case("modulus top bit clear", bytes([key[0] & 0x7f]) + key[1:], message, signature, False),
            Case("even modulus", key[:-1] + bytes([key[-1] & 0xfe]), message, signature, False),
            Case("signature representative equals modulus", key, message, key, False),
            Case("incorrect signature padding scheme", key, message, private.sign(message, other_scheme, digest), False),
        ]
        if profile.pss:
            wrong_mgf = hashes.SHA256() if isinstance(digest, hashes.SHA512) else hashes.SHA512()
            alternatives = (
                ("PSS salt length zero", pss(digest, 0)),
                ("PSS salt length hLen - 1", pss(digest, digest.digest_size - 1)),
                ("PSS salt length hLen + 1", pss(digest, digest.digest_size + 1)),
                ("PSS digest and MGF1 digest differ", pss(wrong_mgf, digest.digest_size)),
            )
            for label, scheme in alternatives:
                alternate_signature = private.sign(message, scheme, digest)
                public.verify(alternate_signature, message, scheme, digest)
                cases.append(Case(label, key, message, alternate_signature, False))
    return valid + common + cases


def published_cases(directory, profile, filename, case_ids):
    source = json.loads((directory / filename).read_text(encoding="utf-8"))
    cases = {}
    for group in source["testGroups"]:
        public = group["publicKey"]
        for vector in group["tests"]:
            number = vector["tcId"]
            if number not in case_ids:
                continue
            if profile.curve:
                key = bytes.fromhex(public["uncompressed"])
            else:
                if int(public["publicExponent"], 16) != 65537:
                    raise ValueError(f"Unexpected Wycheproof RSA exponent in {filename} tcId={number}")
                key = fixed(int(public["modulus"], 16), profile.width)
            result = vector["result"]
            label = f"Wycheproof {filename} tcId={number}"
            if (filename, number) == STRICT_PKCS1_CASE and result == "acceptable":
                result = "invalid"
                label += " (ABC requires the DER DigestInfo NULL)"
            if result not in {"valid", "invalid"}:
                raise ValueError(f"Unspecified Wycheproof result {result}: {filename} tcId={number}")
            cases[number] = Case(
                label, key, bytes.fromhex(vector["msg"]),
                bytes.fromhex(vector["sig"]), result == "valid",
            )
    return [cases[number] for number in case_ids]


def write_corpus(output, wycheproof_dir):
    rsa_keys = {size: rsa.generate_private_key(65537, size * 8) for size in (256, 384, 512)}
    ec_keys = {
        curve: ec.generate_private_key(curve())
        for curve in (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1, ec.SECP256K1)
    }
    rows = [
        "# profile_id|public_key_hex|message_hex|signature_hex|valid_0_or_1\n",
        "# Synthetic cases use ephemeral PyCA/OpenSSL keys.\n",
    ]
    if wycheproof_dir is not None:
        rows += [
            f"# Published case source: https://github.com/C2SP/wycheproof/tree/{WYCHEPROOF_COMMIT}/testvectors_v1\n",
            "# Wycheproof vectors are distributed under Apache-2.0. Individual case IDs are below.\n",
        ]
    for number, profile in enumerate(PROFILES, start=1):
        key = ec_keys[profile.curve] if profile.curve else rsa_keys[profile.width]
        cases = generate_cases(number, profile, key)
        if wycheproof_dir is not None:
            for published_id, filename, case_ids in WYCHEPROOF_INPUTS:
                if published_id == number:
                    cases += published_cases(wycheproof_dir, profile, filename, case_ids)
        for case in cases:
            validate_case(profile, case)
            rows += [
                f"# {case.label}\n",
                f"{number}|{case.key.hex()}|{case.message.hex()}|{case.signature.hex()}|{int(case.valid)}\n",
            ]
    output.write_text("".join(rows), encoding="ascii", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--wycheproof-dir", type=Path, help=f"testvectors_v1 at {WYCHEPROOF_COMMIT}")
    arguments = parser.parse_args()
    write_corpus(arguments.output, arguments.wycheproof_dir)
