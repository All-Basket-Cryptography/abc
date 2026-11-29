"""Extract byte-aligned known answers from the published sponge examples."""

import argparse
import hashlib
from pathlib import Path
import re


SOURCE_NAMES = ("cSHAKE", "KMAC", "KMACXOF", "TupleHash", "TupleHashXOF", "ParallelHash", "ParallelHashXOF")
HEADER = "# profile|message|name|custom|key|tuple|block_size|domain|out_len|expected"


def row(profile, message=b"", *, name=b"", custom=b"", key=b"", items=(), block=0, domain=0, length, expected):
    return "|".join((profile, message.hex(), name.hex(), custom.hex(), key.hex(),
                     ",".join(item.hex() for item in items) if items else "-",
                     str(block), str(domain), str(length),
                     expected.hex() if expected is not None else "!"))


def hex_block(sample, heading):
    block = re.search(heading + r"\s*((?:[0-9A-F]{2}(?: +|\n\s*|$))+)", sample)
    if not block:
        raise ValueError(f"Missing hex block after {heading}")
    return bytes.fromhex(block[1])


def nist(source, name):
    data = (source / f"{name}.txt").read_text(encoding="utf-8").replace("\f", "\n")
    for sample in re.split(r"Sample #\d+", data)[1:]:
        strength = int(re.search(r"Security Strength: (\d+)-bits", sample)[1])
        length = int(re.search(r"Requested output length is (\d+)-bits", sample)[1]) // 8
        expected = hex_block(sample, "Outval is")
        custom_text = re.search(r'S \(as a character string\) is\s*"(.*?)"', sample)[1]
        custom = b"" if custom_text in ("", "(null)") else custom_text.encode("ascii")
        if len(expected) != length:
            raise ValueError(f"Wrong output width for {name}{strength}")
        if name.startswith("Tuple"):
            count = int(re.search(r"Number of Tuples: (\d+)", sample)[1])
            items = tuple(hex_block(sample, rf"Tuple {i}\s*\n") for i in range(1, count + 1))
            yield row(f"{name.lower()}{strength}", custom=custom, items=items, length=length, expected=expected)
        else:
            message = hex_block(sample, r"Data is")
            if name.startswith("KMAC"):
                key = hex_block(sample, "Key is")
            else:
                key = b""
            block = int(re.search(r"Block size \(B\) is (\d+)", sample)[1]) if name.startswith("Parallel") else 0
            yield row(f"{name.lower()}{strength}", message, custom=custom, key=key, block=block,
                      length=length, expected=expected)


def rfc_bytes(argument):
    argument = argument.strip()
    if argument == "\x6000\x60^0":
        return b""
    if argument.startswith("\x60") and argument.endswith("\x60"):
        return bytes.fromhex(argument[1:-1])
    match = re.fullmatch(r"ptn\((\d+)(?:\*\*(\d+))? bytes?\)", argument)
    if match:
        length = int(match[1]) ** int(match[2] or "1")
        if length > 16384:
            return None
        return bytes(i % 251 for i in range(length))
    raise ValueError(f"Unrecognized RFC argument {argument!r}")


def rfc(source):
    content = (source / "rfc9861.txt").read_text(encoding="utf-8")
    pattern = (r"^\s{5}(TurboSHAKE(?:128|256)|KT(?:128|256))\((.*), (\d+)\):\n"
               r"\s+\x60([0-9A-F \n]+)\x60")
    for match in re.finditer(pattern, content, re.M):
        name, arguments, length, digest = match.groups()
        length = int(length)
        expect = bytes.fromhex(digest)
        if len(expect) != length:
            raise ValueError(f"Wrong RFC output length for {name}")
        if name.startswith("Turbo"):
            msg, domain = arguments.split(", D=")
            message = rfc_bytes(msg.removeprefix("M="))
            if message is not None:
                yield row(name.lower(), message, domain=int(domain.strip("\x60"), 16),
                          length=length, expected=expect)
        else:
            msg, customization = arguments.split(", C=")
            message = rfc_bytes(msg.removeprefix("M="))
            custom = rfc_bytes(customization)
            if message is not None and custom is not None:
                yield row(name.lower(), message, custom=custom, length=length, expected=expect)


def ascon(source, name, upstream):
    data = (source / f"{upstream}.txt").read_text(encoding="ascii")
    # Keep rate edges, an empty input, and multi-block cases. XOF examples also vary the output width.
    sample_lengths = {0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 65}
    cases = set()
    for example in re.split(r"\n\s*\n", data):
        fields = dict(re.findall(r"^([A-Za-z]+)\s*=\s*([A-Fa-f0-9]*)$", example, re.M))
        if "Msg" not in fields or ("MD" not in fields and "Output" not in fields):
            continue
        message = bytes.fromhex(fields["Msg"])
        digest = bytes.fromhex(fields.get("MD", fields.get("Output", "")))
        if len(message) in sample_lengths and (message, len(digest)) not in cases:
            cases.add((message, len(digest)))
            yield row(name, message, length=len(digest), expected=digest)
    if not cases:
        raise ValueError(f"No upstream Ascon vectors extracted for {name}")


def boundaries():
    for strength in (128, 256):
        shake = getattr(hashlib, f"shake_{strength}")
        rate = 168 if strength == 128 else 136
        for size in (0, rate - 1, rate, rate + 1):
            message = bytes(i % 251 for i in range(size))
            yield row(f"cshake{strength}", message, length=rate + 1, expected=shake(message).digest(rate + 1))
        for name in ("cshake", "kmac", "kmacxof", "tuplehash", "tuplehashxof", "parallelhash",
                     "parallelhashxof"):
            yield row(f"{name}{strength}", b"abc", custom=b"domain", key=bytes(range(32)) if name.startswith("kmac") else b"",
                      block=4 if name.startswith("parallel") else 0,
                      items=(b"abc", b"") if name.startswith("tuple") else (), length=0, expected=b"")
        for name in ("parallelhash", "parallelhashxof"):
            yield row(f"{name}{strength}", b"abc", length=32, expected=None)
        for domain, length in ((0, 32), (128, 32), (31, 0)):
            yield row(f"turboshake{strength}", b"abc", domain=domain, length=length, expected=None)
        yield row(f"kt{strength}", b"abc", length=0, expected=None)
    yield row("ascon-xof128", b"abc", length=0, expected=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path, help="published examples converted with pdftotext -layout")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rows = [HEADER]
    for name in SOURCE_NAMES:
        rows.append(f"# NIST example values, {name}_samples.pdf")
        rows.extend(nist(args.sources, name))
    rows.append("# RFC 9861 section 5, byte-aligned complete outputs")
    rows.extend(rfc(args.sources))
    rows.append("# Ascon reference KATs, final NIST SP 800-232 variant")
    rows.extend(ascon(args.sources, "ascon-hash256", "asconhash256"))
    rows.extend(ascon(args.sources, "ascon-xof128", "asconxof128"))
    rows.append("# SHAKE fallback, lengths and invalid parameters")
    rows.extend(boundaries())
    args.output.write_text("\n".join(rows) + "\n", encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
