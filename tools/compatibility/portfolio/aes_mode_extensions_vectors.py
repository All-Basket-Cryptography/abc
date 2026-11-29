"""Generate the public AES mode corpus from CAVP, RFC 3962, and PyCA CBC."""

from pathlib import Path
import argparse
from hashlib import shake_256
import re
from zipfile import ZipFile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.decrepit.ciphers import modes as feedback


ROOT = Path(__file__).resolve().parents[3]
MODES = ("cfb8", "cfb128", "ofb", "cbc-cs1", "cbc-cs2", "cbc-cs3", "gmac")


def fields(data):
    form = {}
    header = {}
    for raw_line in data.splitlines():
        line = raw_line.strip()
        if not line:
            if form:
                yield header.copy(), form
                form = {}
        elif line.startswith("["):
            content = line[1:-1]
            name, sep, value = content.partition("=")
            if sep:
                header[name.strip().upper()] = int(value.strip())
            else:
                header = {"DIRECTION": name}
        elif not line.startswith("#"):
            name, _, value = line.partition("=")
            form[name.strip().upper()] = value.strip()
    if form:
        yield header.copy(), form


def cavp_cipher(directory):
    with ZipFile(directory / "aesmmt.zip") as archive:
        for mode_index, mode in enumerate(("CFB8", "CFB128", "OFB")):
            for width_index, bits in enumerate((128, 192, 256), 1):
                file = f"{mode}MMT{bits}.rsp"
                yield f"# NIST CAVP AES MMT {file}, ENCRYPT counts 0–9"
                for settings, case in fields(archive.read(file).decode("ascii")):
                    if settings["DIRECTION"] == "ENCRYPT":
                        yield "|".join((str(3 * mode_index + width_index), case["KEY"], case["IV"],
                                        case["PLAINTEXT"], case["CIPHERTEXT"]))


def cavp_gmac(directory):
    with ZipFile(directory / "gcmtestvectors.zip") as archive:
        for index, bits in enumerate((128, 192, 256), 19):
            file = f"gcmEncryptExtIV{bits}.rsp"
            yield f"# NIST CAVP {file}, IVlen 96, PTlen 0, Taglen 128, Count 0 per AADlen"
            for settings, case in fields(archive.read(file).decode("ascii")):
                if (settings.get("IVLEN") == 96 and settings.get("PTLEN") == 0
                        and settings.get("TAGLEN") == 128 and case["COUNT"] == "0"):
                    yield "|".join((str(index), case["KEY"], case["IV"], case["AAD"], case["TAG"]))


def rfc_cts(directory):
    def hex_rows(block):
        return "".join(
            "".join(line.split()) for line in re.findall(r"^\s*[0-9a-f]{4}:\s*([a-f0-9 ]+)$",
                                                        block.strip(), flags=re.M)
        )

    whole = (directory / "rfc3962.txt").read_text(encoding="utf-8")
    text = whole.split("Some test vectors for CBC with ciphertext stealing", 1)[1]
    text = text.split("Normative References", 1)[0]
    key_text, _, _ = text.split("AES 128-bit key:", 1)[1].partition("IV:")
    key = hex_rows(key_text)
    assert len(key) == 32
    yield "# RFC 3962 Appendix B CBC-CS3 multi-block examples"
    samples = re.findall(r"(?m)^\s+IV:\s*\n(.*?)\n\s+Input:\s*\n(.*?)\n\s+Output:\s*\n(.*?)\n\s+Next IV:",
                         text, flags=re.S)
    widths = []
    for iv, message, ciphertext in samples:
        values = tuple(hex_rows(block) for block in (iv, message, ciphertext))
        assert len(values[0]) == 32 and len(values[1]) == len(values[2])
        widths.append(len(values[1]) // 2)
        yield "|".join(("16", key, *values))
    assert widths == [17, 31, 32, 47, 48, 64], widths


def encode(mode, key, iv, data):
    if mode == "gmac":
        return AESGCM(key).encrypt(iv, b"", data)
    if mode.startswith("cbc"):
        padded = data + bytes((-len(data)) % 16)
        engine = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        raw = engine.update(padded) + engine.finalize()
        if len(data) == 16:
            return raw
        width = len(data) % 16 or 16
        prefix, penultimate, final = raw[:-32], raw[-32:-16], raw[-16:]
        short = penultimate[:width]
        if mode == "cbc-cs1" or (mode == "cbc-cs2" and width == 16):
            return prefix + short + final
        return prefix + final + short
    factory = {"cfb8": feedback.CFB8, "cfb128": feedback.CFB, "ofb": feedback.OFB}[mode]
    engine = Cipher(algorithms.AES(key), factory(iv)).encryptor()
    return engine.update(data) + engine.finalize()


def row(profile, key, iv, data, result):
    output = "-" if result is None else result.hex()
    return "|".join((str(profile), key.hex(), iv.hex(), data.hex(), output))


def generated_cases():
    for mode_index, mode in enumerate(MODES):
        for width_index, key_width in enumerate((16, 24, 32), 1):
            profile = mode_index * 3 + width_index
            iv_width = 12 if mode == "gmac" else 16
            prefix = f"ABC public AES extensions {profile}".encode("ascii")
            key = shake_256(prefix + b" key").digest(key_width)
            iv = shake_256(prefix + b" iv").digest(iv_width)
            basic = [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 256, 4096]
            if mode.startswith("cbc"):
                basic += [257, 4097]
            yield f"# Deterministic boundaries, profile {profile} ({mode}, {key_width * 8}-bit key)"
            for size in basic:
                data = shake_256(prefix + f" data {size}".encode("ascii")).digest(size)
                allowed = ((mode != "cfb128" or size % 16 == 0)
                           and (not mode.startswith("cbc") or size >= 16))
                yield row(profile, key, iv, data, encode(mode, key, iv, data) if allowed else None)
            yield row(profile, key[:-1], iv, bytes(16), None)
            yield row(profile, key, iv[:-1], bytes(16), None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "src/internal/providers/aes-mode-extensions/vectors.txt")
    args = parser.parse_args()
    published = [*cavp_cipher(args.reference), *cavp_gmac(args.reference), *rfc_cts(args.reference)]
    for line in published:
        if line.startswith("#"):
            continue
        raw_profile, key, iv, data, expected = line.split("|")
        profile = int(raw_profile)
        mode = MODES[(profile - 1) // 3]
        actual = encode(mode, bytes.fromhex(key), bytes.fromhex(iv), bytes.fromhex(data))
        if actual != bytes.fromhex(expected):
            raise ValueError(f"independent published vector mismatch for profile {profile}")
    lines = [
        "# profile_id|key_hex|iv_or_nonce_hex|input_hex|output_hex_or_dash",
        "# CAVP archives: NIST aesmmt.zip and gcmtestvectors.zip",
        "# RFC 3962 Appendix B: https://www.rfc-editor.org/rfc/rfc3962.html#appendix-B",
        "# Deterministic cases use PyCA/OpenSSL CBC, feedback, and empty-plaintext GCM.",
        *published,
        *generated_cases(),
    ]
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{sum(not line.startswith('#') for line in lines)} vectors in {args.output}")


if __name__ == "__main__":
    main()
