"""Project the published NIST CCM VNT cases for the ABC packet profile."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from make_vectors import ccm_reference

CAVP_SHA256 = "0e3c96761bd8f1a0b4dfe666146c32f7d367a49968375ff091b8da9ecaa673aa"
BASE_FIXTURE = Path(__file__).with_name("vectors.txt")
LENGTH_KEYS = {"Alen", "Plen", "Nlen", "Tlen"}


def matching_rows(text):
    sizes = {}
    fields = {}
    for line in map(str.strip, text.splitlines()):
        section = re.fullmatch(r"\[(\w+)\s*=\s*(\d+)\]", line)
        if section:
            name, value = section.groups()
            sizes[name] = int(value)
            fields.clear()
            continue
        name, marker, value = line.partition(" = ")
        if not marker:
            continue
        if name in LENGTH_KEYS:
            sizes[name] = int(value)
            continue
        fields[name] = value
        if name == "CT" and sizes.get("Nlen") == 12 and sizes.get("Tlen") == 16:
            yield [bytes.fromhex(fields[key]) for key in ("Key", "Nonce", "Adata", "Payload", "CT")]


def project(archive):
    if sha256(archive.read_bytes()).hexdigest() != CAVP_SHA256:
        raise ValueError("Use the exact NIST CCM archive identified in the qualification guide")
    rows = []
    with ZipFile(archive) as cases:
        for bits in (128, 192, 256):
            entries = list(matching_rows(cases.read(f"VNT{bits}.rsp").decode("ascii")))
            if len(entries) != 10:
                raise ValueError(f"Expected ten AES-{bits}-CCM cases")
            for key, nonce, aad, plaintext, expected in entries:
                if (len(key) * 8, len(nonce), len(aad), len(plaintext), len(expected)) != (bits, 12, 32, 24, 40):
                    raise ValueError("A projected vector does not match the fixed profile")
                box = AESCCM(key, tag_length=16)
                if (ccm_reference(key, nonce, aad, plaintext) != expected or
                        box.encrypt(nonce, plaintext, aad) != expected or box.decrypt(nonce, expected, aad) != plaintext):
                    raise ValueError("Provider or reference diverged from the NIST response")
                prefix = (key.hex(), nonce.hex(), aad.hex())
                profile = f"aes{bits}-ccm"
                rows.append("|".join((profile, "seal", *prefix, plaintext.hex(), expected.hex())))
                rows.append("|".join((profile, "open", *prefix, expected.hex(), plaintext.hex())))
    return ("\n".join(rows) + "\n").encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="new combined fixture path")
    args = parser.parse_args()
    extra = project(args.archive)
    fixture = BASE_FIXTURE.read_bytes() + b"# NIST CCM VNT with 12-byte nonces and full tags\n" + extra
    with args.output.open("xb") as stream:
        stream.write(fixture)
    print("30 official AES-CCM cases agreed with both references, yielding 60 added replay rows")


if __name__ == "__main__":
    main()
