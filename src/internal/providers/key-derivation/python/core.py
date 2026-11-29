"""Byte-aligned KDF profiles backed by CPython's hash/HMAC and ABC KMAC."""

from collections.abc import Callable
import hashlib
import hmac
from operator import index
from struct import Struct
from typing import Literal

from src.internal.inputs.bytes_input import snapshot
from src.internal.providers.sponge.python.keccak_profiles import kmac


BytesLike = bytes | bytearray | memoryview
Digest = Literal["sha256", "sha384", "sha512", "sha3_256"]
_PROFILES = {"sha256": (32, 64), "sha384": (48, 128), "sha512": (64, 128), "sha3_256": (32, 136)}
_MAX_BYTES = 0x1FFFFFFF
_ZERO_SALT = bytes(136)
_TLS_PREFIX = b"tls13 "
_COUNTER = Struct(">I")
_TLS_LENGTH = Struct(">H")


def _check_length(length: int, maximum: int = _MAX_BYTES) -> int:
    length = index(length)
    if not 1 <= length <= maximum:
        raise ValueError("requested output length is outside the profile limit")
    return length


def _nonempty(data: BytesLike) -> bytes:
    data = snapshot(data)
    if not data:
        raise ValueError("key or shared secret is empty")
    return data


def _derive_blocks(length: int, width: int, digest: Callable[[bytes], bytes]) -> bytes:
    output = bytearray(length)
    for counter, offset in enumerate(range(0, length, width), 1):
        output[offset:offset + width] = digest(_COUNTER.pack(counter))[:length - offset]
    return bytes(output)


def counter_hmac(hash_name: Digest, key: BytesLike, fixed_info: BytesLike, length: int) -> bytes:
    length = _check_length(length)
    initial = hmac.new(_nonempty(key), digestmod=hash_name)
    fixed_info = snapshot(fixed_info)

    def digest(counter: bytes) -> bytes:
        mac = initial.copy()
        mac.update(counter)
        mac.update(fixed_info)
        return mac.digest()

    return _derive_blocks(length, _PROFILES[hash_name][0], digest)


def one_step(hash_name: Digest, secret: BytesLike, info: BytesLike, length: int) -> bytes:
    length = _check_length(length)
    secret = _nonempty(secret)
    info = snapshot(info)

    def digest(counter: bytes) -> bytes:
        state = hashlib.new(hash_name, counter)
        state.update(secret)
        state.update(info)
        return state.digest()

    return _derive_blocks(length, _PROFILES[hash_name][0], digest)


def one_step_hmac(
    hash_name: Digest, secret: BytesLike, info: BytesLike, salt: BytesLike, length: int,
) -> bytes:
    length = _check_length(length)
    secret = _nonempty(secret)
    info = snapshot(info)
    salt = snapshot(salt)
    width, block_width = _PROFILES[hash_name]
    initial = hmac.new(salt or _ZERO_SALT[:block_width], digestmod=hash_name)

    def digest(counter: bytes) -> bytes:
        mac = initial.copy()
        mac.update(counter)
        mac.update(secret)
        mac.update(info)
        return mac.digest()

    return _derive_blocks(length, width, digest)


def x963(hash_name: Digest, secret: BytesLike, info: BytesLike, length: int) -> bytes:
    length = _check_length(length)
    initial = hashlib.new(hash_name, _nonempty(secret))
    info = snapshot(info)

    def digest(counter: bytes) -> bytes:
        state = initial.copy()
        state.update(counter)
        state.update(info)
        return state.digest()

    return _derive_blocks(length, _PROFILES[hash_name][0], digest)


def _tls_info(label: BytesLike, context: BytesLike, length: int) -> bytes:
    label = snapshot(label)
    context = snapshot(context)
    if not 1 <= len(label) <= 249 or len(context) > 255:
        raise ValueError("TLS label or context length is outside the profile limit")
    return b"".join((
        _TLS_LENGTH.pack(length), bytes((len(_TLS_PREFIX) + len(label),)), _TLS_PREFIX, label,
        bytes((len(context),)), context,
    ))


def tls_expand_label(
    hash_name: Literal["sha256", "sha384"], secret: BytesLike, label: BytesLike,
    context: BytesLike, length: int,
) -> bytes:
    width = _PROFILES[hash_name][0]
    length = _check_length(length, 255 * width)
    secret = snapshot(secret)
    if len(secret) != width:
        raise ValueError("TLS secret length must equal the digest length")
    framed = _tls_info(label, context, length)
    initial = hmac.new(secret, digestmod=hash_name)
    output = bytearray(length)
    previous = b""
    for counter, offset in enumerate(range(0, length, width), 1):
        mac = initial.copy()
        mac.update(previous)
        mac.update(framed)
        mac.update(bytes((counter,)))
        previous = mac.digest()
        output[offset:offset + width] = previous[:length - offset]
    return bytes(output)


def kmac_derive(
    rate: int, minimum_key: int, key: BytesLike, label: BytesLike, context: BytesLike, length: int,
) -> bytes:
    length = _check_length(length)
    key = snapshot(key)
    if len(key) < minimum_key:
        raise ValueError("key is shorter than the profile minimum")
    return kmac(rate, False, key, snapshot(context), snapshot(label), length)
