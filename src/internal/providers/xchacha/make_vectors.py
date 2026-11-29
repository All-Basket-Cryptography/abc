"""Regenerate XChaCha interoperability cases with published known-answer anchors."""
import argparse
from hashlib import shake_256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "python"))
from core import _hchacha20, open_authenticated, seal, xor  # noqa: E402

STREAM = "xchacha20"
AEAD = "xchacha20-poly1305"


def sample(label, size):
    return shake_256(f"abc-xchacha-v1:{label}".encode("ascii")).digest(size)


def known_answers():
    # draft-irtf-cfrg-xchacha-03 section 2.2.1 and Appendix A.3.
    key = bytes(range(32))
    prefix = bytes.fromhex("000000090000004a0000000031415927")
    subkey = bytes.fromhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    if _hchacha20(key, prefix) != subkey:
        raise ValueError("Published HChaCha20 test vector differed")

    key = bytes(range(0x80, 0xa0))
    nonce = bytes(range(0x40, 0x57)) + b"\x58"
    keystream = bytes.fromhex(
        "1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a"
        "adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d"
        "29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4"
        "cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25"
        "5e76"
    )
    for counter in (0, 1):
        expected = keystream[counter * 64:]
        plaintext = bytes(len(expected))
        if xor(key, nonce, counter, plaintext) != expected:
            raise ValueError("Published XChaCha20 keystream differed")
        yield STREAM, "xor", key, nonce, counter, b"", plaintext, expected

    nonce = bytes(range(0x40, 0x58))
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = bytes.fromhex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e"
    )
    packet = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
    )
    if seal(key, nonce, aad, plaintext) != packet or open_authenticated(key, nonce, aad, packet) != plaintext:
        raise ValueError("Published XChaCha20-Poly1305 vector differed")
    yield AEAD, "seal", key, nonce, None, aad, plaintext, packet
    yield AEAD, "open", key, nonce, None, aad, packet, plaintext


def flip(value, index=0):
    changed = bytearray(value)
    changed[index] ^= 1
    return bytes(changed)


def cases():
    yield from known_answers()
    sizes = (0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 257)
    for index, size in enumerate(sizes):
        key, nonce = sample(f"raw-key-{size}", 32), sample(f"raw-nonce-{size}", 24)
        message = sample(f"raw-message-{size}", size)
        packet = xor(key, nonce, index, message)
        yield STREAM, "xor", key, nonce, index, b"", message, packet
        if size:
            yield STREAM, "xor", key, nonce, index, b"", packet, message

        key, nonce = sample(f"aead-key-{size}", 32), sample(f"aead-nonce-{size}", 24)
        aad, message = sample(f"aad-{size}", sizes[-index - 1]), sample(f"aead-message-{size}", size)
        packet = seal(key, nonce, aad, message)
        yield AEAD, "seal", key, nonce, None, aad, message, packet
        yield AEAD, "open", key, nonce, None, aad, packet, message
        yield AEAD, "open", key, nonce, None, aad, flip(packet, -1), None
        yield AEAD, "open", key, nonce, None, flip(aad) if aad else b"\x01", packet, None
        yield AEAD, "open", key, flip(nonce, 15), None, aad, packet, None
        yield AEAD, "open", key, flip(nonce, 23), None, aad, packet, None
        if size:
            yield AEAD, "open", key, nonce, None, aad, flip(packet), None

    key, nonce = bytes(32), bytes(24)
    for counter, size, allowed in ((2**32 - 1, 0, True), (2**32 - 1, 64, True),
                                   (2**32 - 1, 65, False), (2**32 - 2, 128, True),
                                   (2**32 - 2, 129, False)):
        message = sample(f"edge-{size}", size)
        yield STREAM, "xor", key, nonce, counter, b"", message, xor(key, nonce, counter, message) if allowed else None
    for size in (0, 1, 15):
        yield AEAD, "open", key, nonce, None, b"", bytes(size), None


def render():
    lines = ["# ABC XChaCha interoperability vectors v1",
             "# profile|operation|key|nonce|counter (decimal)|aad|input|expected (! for rejection)",
             "# Published anchors: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3"]
    for profile, operation, key, nonce, counter, aad, data, expected in cases():
        lines.append("|".join((profile, operation, key.hex(), nonce.hex(), "" if counter is None else str(counter),
                               aad.hex(), data.hex(), "!" if expected is None else expected.hex())))
    return ("\n".join(lines) + "\n").encode("ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Replace the checked-in fixture")
    args = parser.parse_args()
    path = ROOT / "vectors.txt"
    if args.write:
        expected = render()
        path.write_bytes(expected)
        print(f"wrote {sum(not row.startswith(b'#') for row in expected.splitlines())} XChaCha vectors")
    else:
        subprocess.run([sys.executable, "-B", str(ROOT / "python/check.py"), str(path)], check=True)
