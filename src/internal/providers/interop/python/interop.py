"""Use system cryptographic primitives through the byte-oriented profile API."""

import hashlib
import hmac
from importlib import import_module


_keccak = import_module("src.crypto.hash.keccak-p1600.impl.python.abc_keccak_p1600")
_HASHES = ("sha1", "sm3", "ripemd160")
_MACS = ("sha1", "sm3", "ripemd160", "sha224", "sha512_224", "sha512_256", "sha3_224", "sha3_384")
_OTP = ("sha1", "sha1", "sha256", "sha512")
_EXPANSIONS = (("sha3_256", 32), ("sha3_512", 64), ("sm3", 32))
_NATIVE_MAX = (1 << 31) - 1


def _check_size(size, minimum, maximum):
    if type(size) is not int or not minimum <= size <= maximum:
        raise ValueError("Invalid output size")


def _otp(name, key, factor, digits, use_time):
    _check_size(digits, 6, 8)
    if len(key) < 16:
        raise ValueError("OTP requires at least 16 key bytes")
    if type(factor) is not int or not 0 <= factor < 1 << 64:
        raise ValueError("OTP moving factor must be an unsigned 64-bit integer")
    counter = factor // 30 if use_time else factor
    block = hmac.digest(key, counter.to_bytes(8, "big"), name)
    offset = block[-1] & 15
    number = int.from_bytes(block[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % (10 ** digits):0{digits}d}".encode("ascii")


def _hkdf(name, width, key, salt, context, length):
    _check_size(length, 0, 255 * width)
    if not length:
        return b""
    prk = hmac.digest(salt or bytes(width), key, name)
    blocks = bytearray()
    previous = b""
    for index in range(1, (length + width - 1) // width + 1):
        mac = hmac.new(prk, previous, name)
        mac.update(context)
        mac.update(bytes((index,)))
        previous = mac.digest()
        blocks.extend(previous)
    return bytes(blocks[:length])


def run(id: int, key: bytes, input: bytes, context: bytes, factor: int, size: int) -> bytes:
    """Evaluate the profile selected by a public algorithm facade."""
    for value in (key, input, context):
        if not isinstance(value, bytes):
            raise TypeError("Expected bytes input")
        if len(value) > _NATIVE_MAX:
            raise ValueError("Input is too long")
    if type(id) is not int or not 1 <= id <= 20:
        raise ValueError("Unknown interop profile")
    if id <= 3:
        return hashlib.new(_HASHES[id - 1], input).digest()
    if id == 4:
        sponge = _keccak.ByteSponge(136, 24)
        sponge.update(input)
        return sponge.reader(0x01).read(32)
    if id <= 12:
        return hmac.digest(key, input, _MACS[id - 5])
    if id <= 16:
        return _otp(_OTP[id - 13], key, factor, size, id != 13)
    if id == 17:
        _check_size(size, 1, _NATIVE_MAX)
        if type(factor) is not int or not 1 <= factor <= _NATIVE_MAX:
            raise ValueError("Invalid PBKDF2 round count")
        return hashlib.pbkdf2_hmac("sha1", key, input, factor, size)
    name, width = _EXPANSIONS[id - 18]
    return _hkdf(name, width, key, input, context, size)
