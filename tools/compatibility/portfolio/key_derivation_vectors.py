"""Assemble public ACVP, RFC 9001, and independent OpenSSL KDF examples."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import subprocess

ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
HASHES = {"SHA2-256": ("sha256", "SHA256", 32), "SHA2-384": ("sha384", "SHA384", 48),
          "SHA2-512": ("sha512", "SHA512", 64), "SHA3-256": ("sha3-256", "SHA3-256", 32)}
DIGESTS = {value[0]: value[1:] for value in HASHES.values()}
TLS_PREFIX = b"tls13 "


def row(profile, secret, info, salt, label, length, expected):
    return "|".join((profile, secret.hex(), info.hex(), salt.hex(), label.hex(), str(length),
                     expected.hex() if expected is not None else "!"))


def acvp(source, name):
    return json.loads((source / f"{name}.json").read_text(encoding="utf8"))["testGroups"]


def counters(secret, info, salt, label, length, profile):
    variant = next(key for key in DIGESTS if profile.endswith(key))
    digest = variant.replace("-", "_")
    width = DIGESTS[variant][1]
    result = []
    previous = b""
    for i in range(1, (length + width - 1) // width + 1):
        counter = i.to_bytes(4, "big")
        if profile.startswith("kbkdf-ctr-"):
            block = hmac.digest(secret, counter + info, digest)
        elif profile.startswith("onestep-hmac-"):
            block = hmac.digest(salt, counter + secret + info, digest)
        elif profile.startswith("onestep-"):
            block = hashlib.new(digest, counter + secret + info).digest()
        elif profile.startswith("x963kdf-"):
            block = hashlib.new(digest, secret + counter + info).digest()
        else:
            wire = length.to_bytes(2, "big") + bytes([6 + len(label)]) + TLS_PREFIX + label
            wire += bytes([len(info)]) + info
            block = hmac.digest(secret, previous + wire + bytes([i]), digest)
            previous = block
        result.append(block)
    return b"".join(result)[:length]


def verified(source, group, test, fields):
    profile, secret, info, salt, label, length, expected = fields
    if not profile.startswith("kbkdf-kmac"):
        actual = counters(secret, info, salt, label, length, profile)
        if actual != expected:
            raise ValueError(f"ACVP result mismatch in {source} tgId {group['tgId']} tcId {test['tcId']}")
    yield f"# ACVP {source} tgId={group['tgId']} tcId={test['tcId']}"
    yield row(*fields)


def acvp_examples(source):
    suite = "KDF-1.0"
    groups = [g for g in acvp(source, suite) if g["kdfMode"] == "counter" and g["counterLength"] == 32
              and g["counterLocation"] == "before fixed data" and g["testType"] == "AFT"]
    for algorithm, (suffix, _, width) in HASHES.items():
        matching = [g for g in groups if g["macMode"] == "HMAC-" + algorithm and g["keyOutLength"] % 8 == 0]
        for group in (min(matching, key=lambda g: g["keyOutLength"]),
                      min((g for g in matching if width * 8 < g["keyOutLength"]),
                          key=lambda g: g["keyOutLength"])):
            for test in group["tests"][:2]:
                yield from verified(suite, group, test, ("kbkdf-ctr-hmac-" + suffix,
                    bytes.fromhex(test["keyIn"]), bytes.fromhex(test["fixedData"]), b"", b"",
                    group["keyOutLength"] // 8, bytes.fromhex(test["keyOut"])))

    suite = "KDA-OneStep-Sp800-56Cr2"
    groups = [g for g in acvp(source, suite) if g["testType"] == "AFT"
              and g["kdfConfiguration"]["fixedInfoPattern"] == "t||uPartyInfo||vPartyInfo||l"]
    for hmac_mode in (False, True):
        aux = "HMAC-SHA2-512" if hmac_mode else "SHA2-512"
        matching = sorted((g for g in groups if g["kdfConfiguration"]["auxFunction"] == aux),
                          key=lambda g: g["zLength"])
        for group in matching[:2]:
            for test in group["tests"][:2]:
                params = test["kdfParameter"]
                party = (bytes.fromhex(test[f"fixedInfoParty{name}"].get(field, ""))
                         for name in ("U", "V") for field in ("partyId", "ephemeralData"))
                length = params["l"]
                info = bytes.fromhex(params["t"]) + b"".join(party) + length.to_bytes(4, "big")
                profile = "onestep-" + ("hmac-" if hmac_mode else "") + "sha512"
                yield from verified(suite, group, test, (profile, bytes.fromhex(params["z"]), info,
                    bytes.fromhex(params.get("salt", "")), b"", length // 8, bytes.fromhex(test["dkm"])))

    suite = "kdf-components-ansix9.63-1.0"
    groups = [g for g in acvp(source, suite) if g["testType"] == "AFT" and g["keyDataLength"] % 8 == 0]
    for algorithm, (suffix, _, _) in HASHES.items():
        matches = [g for g in groups if g["hashAlg"] == algorithm]
        for with_info in (False, True):
            group = min((g for g in matches if bool(g["sharedInfoLength"]) == with_info),
                        key=lambda g: g["fieldSize"])
            for test in group["tests"][:2]:
                yield from verified(suite, group, test, ("x963kdf-" + suffix, bytes.fromhex(test["z"]),
                    bytes.fromhex(test["sharedInfo"]), b"", b"", group["keyDataLength"] // 8,
                    bytes.fromhex(test["keyData"])))

    suite = "KDF-KMAC-Sp800-108r1"
    for group in acvp(source, suite):
        strength = int(group["macMode"].split("-")[1])
        selected = [test for test in group["tests"] if test["derivedKeyLength"] % 8 == 0
                    and len(test["keyDerivationKey"]) >= strength // 4]
        selected.sort(key=lambda test: len(test["keyDerivationKey"]) + len(test["context"]))
        for test in selected[:4]:
            yield from verified(suite, group, test, (f"kbkdf-kmac{strength}", bytes.fromhex(test["keyDerivationKey"]),
                bytes.fromhex(test["context"]), b"", bytes.fromhex(test["label"]),
                test["derivedKeyLength"] // 8, bytes.fromhex(test["derivedKey"])))


def rfc_examples():
    yield "# RFC 9001 Appendix A.1"
    initial = bytes.fromhex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
    client = bytes.fromhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    server = bytes.fromhex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    for secret, label, expected in [
        (initial, b"client in", client.hex()),
        (initial, b"server in", server.hex()),
        (client, b"quic key", "1f369613dd76d5467730efcbe3b1a22d"),
        (client, b"quic iv", "fa044b2f42a3fd3b46fb255c"),
        (client, b"quic hp", "9f50449e04a0e810283a1e9933adedd2"),
        (server, b"quic key", "cf3a5331653c364c88f0f379b6067e37"),
    ]:
        known = bytes.fromhex(expected)
        yield row("tls13-expand-label-sha256", secret, b"", b"", label, len(known), known)


def oracle(executable, profile, secret, info, salt, label, length):
    if profile.startswith("kbkdf-kmac"):
        strength = profile.removeprefix("kbkdf-kmac")
        args = ["mac", "-macopt", "hexkey:" + secret.hex(), "-macopt", "hexcustom:" + label.hex(),
                "-macopt", f"size:{length}", "KMAC-" + strength]
        result = subprocess.run([executable, *args], input=info, check=True, capture_output=True)
    else:
        variant = next(key for key in DIGESTS if profile.endswith(key))
        digest = DIGESTS[variant][0]
        options = ["digest:" + digest]
        if profile.startswith("kbkdf-ctr-"):
            name = "KBKDF"
            options += ["mac:HMAC", "use-l:0", "use-separator:0", "hexkey:" + secret.hex(),
                        "hexinfo:" + info.hex()]
        elif profile.startswith("tls13-"):
            name = "TLS13-KDF"
            options += ["mode:EXPAND_ONLY", "hexkey:" + secret.hex(), "hexprefix:" + TLS_PREFIX.hex(),
                        "hexlabel:" + label.hex(), "hexdata:" + info.hex()]
        else:
            name = "X963KDF" if profile.startswith("x963kdf-") else "SSKDF"
            options += ["hexsecret:" + secret.hex(), "hexinfo:" + info.hex()]
            if profile.startswith("onestep-hmac-"):
                options += ["mac:HMAC"]
                if salt:
                    options += ["hexsalt:" + salt.hex()]
        args = ["kdf", "-keylen", str(length)]
        for option in options:
            args.extend(["-kdfopt", option])
        result = subprocess.run([executable, *args, name], check=True, capture_output=True)
    return bytes.fromhex(result.stdout.decode("ascii").replace(":", ""))


def boundaries(executable):
    for prefix, suffixes in [
        ("kbkdf-ctr-hmac-", DIGESTS), ("onestep-", DIGESTS), ("onestep-hmac-", DIGESTS),
        ("x963kdf-", DIGESTS), ("tls13-expand-label-", ("sha256", "sha384")),
        ("kbkdf-kmac", ("128", "256")),
    ]:
        for suffix in suffixes:
            profile = prefix + suffix
            tls = prefix.startswith("tls")
            kmac = prefix == "kbkdf-kmac"
            width = 32 if kmac else DIGESTS[suffix][1]
            secret = bytes(range(width if tls else 32))
            label = b"derived key" if tls or kmac else b""
            for length, info, salt in [(1, b"", b""), (width, b"peer context", b""),
                                       (width + 1, b"peer context", b"\x00\x01\x02"),
                                       (2 * width + 13, b"\xff\x00\x80", bytes(range(192)))]:
                if prefix.startswith("kbkdf-ctr"):
                    info = b"derived key\x00" + info + (length * 8).to_bytes(4, "big")
                salt = salt if prefix.startswith("onestep-hmac-") else b""
                expected = oracle(executable, profile, secret, info, salt, label, length)
                if not kmac and counters(secret, info, salt, label, length, profile) != expected:
                    raise ValueError(f"Independent OpenSSL and Python computations disagree for {profile}")
                yield row(profile, secret, info, salt, label, length, expected)
            yield row(profile, secret, b"", b"", label, 0, None)
            yield row(profile, b"", b"", b"", label, width, None)
            if tls:
                boundary_label = b"a" * 249
                boundary_context = b"b" * 255
                expected = oracle(executable, profile, secret, boundary_context, b"", boundary_label, width + 1)
                yield row(profile, secret, boundary_context, b"", boundary_label, width + 1, expected)
                expected = oracle(executable, profile, secret, b"", b"", label, 255 * width)
                yield row(profile, secret, b"", b"", label, 255 * width, expected)
                yield row(profile, secret, b"", b"", label, 255 * width + 1, None)
                yield row(profile, secret, b"b" * 256, b"", label, width, None)
                yield row(profile, secret, b"", b"", b"a" * 250, width, None)
                yield row(profile, secret, b"", b"", b"", width, None)
                yield row(profile, secret[:-1], b"", b"", label, width, None)
            if kmac:
                yield row(profile, bytes(int(suffix) // 8 - 1), b"", b"", label, width, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("acvp_json", type=Path, help="ACVP internalProjection JSON files named by suite")
    parser.add_argument("output", type=Path)
    parser.add_argument("--openssl", default="openssl")
    options = parser.parse_args()
    rows = ["# profile|secret|info|salt|label|length|expected", f"# ACVP revision {ACVP_COMMIT}"]
    rows.extend(acvp_examples(options.acvp_json))
    rows.extend(rfc_examples())
    rows.append("# OpenSSL SP 800-108, 800-56C, X963, TLS13, and KMAC independent references and API boundaries")
    rows.extend(boundaries(options.openssl))
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text("\n".join(rows) + "\n", encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
