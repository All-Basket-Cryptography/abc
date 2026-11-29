"""Byte-oriented SP 800-185 and RFC 9861 composition over Keccak-p[1600]."""

from collections.abc import Sequence
from importlib import import_module
from operator import index

_keccak = import_module("src.crypto.hash.keccak-p1600.impl.python.abc_keccak_p1600")
ByteSponge = _keccak.ByteSponge
BytesLike = _keccak.BytesLike

_SHAKE = 0x1F
_CSHAKE = 0x04
_TREE_CHUNK = 8192
_ZEROES = bytes(168)
_DIVIDER = b"\x03" + bytes(7)
_TERMINATOR = b"\xff\xff"


def _input(data: BytesLike) -> memoryview:
    view = memoryview(data)
    if view.ndim != 1 or view.itemsize != 1:
        raise TypeError("expected a one-dimensional single-byte buffer")
    return view


def _length(length: int, minimum: int = 0) -> int:
    length = index(length)
    if length < minimum:
        raise ValueError("invalid output length")
    return length


def _encode(value: int, *, left: bool = False, tree: bool = False) -> bytes:
    size = max(0 if tree else 1, (value.bit_length() + 7) // 8)
    encoded = value.to_bytes(size, "big")
    count = bytes((size,))
    return count + encoded if left else encoded + count


def _encode_string(sponge: ByteSponge, data: BytesLike) -> int:
    view = _input(data)
    prefix = _encode(len(view) * 8, left=True)
    sponge.update(prefix)
    sponge.update(view)
    return len(prefix) + len(view)


def _bytepad(sponge: ByteSponge, rate: int, *strings: BytesLike) -> None:
    prefix = _encode(rate, left=True)
    sponge.update(prefix)
    size = len(prefix)
    for data in strings:
        size += _encode_string(sponge, data)
    sponge.update(_ZEROES[:(-size) % rate])


def _xof(rate: int, rounds: int, message: BytesLike, domain: int, length: int) -> bytes:
    sponge = ByteSponge(rate, rounds)
    sponge.update(message)
    return sponge.reader(domain).read(length)


def cshake(rate: int, message: BytesLike, name: BytesLike, custom: BytesLike, length: int) -> bytes:
    length = _length(length)
    name, custom = _input(name), _input(custom)
    if not name and not custom:
        return _xof(rate, 24, message, _SHAKE, length)
    sponge = ByteSponge(rate, 24)
    _bytepad(sponge, rate, name, custom)
    sponge.update(message)
    return sponge.reader(_CSHAKE).read(length)


def _finish(sponge: ByteSponge, length: int, extendable: bool) -> bytes:
    sponge.update(_encode(0 if extendable else length * 8))
    return sponge.reader(_CSHAKE).read(length)


def kmac(rate: int, extendable: bool, key: BytesLike, message: BytesLike, custom: BytesLike, length: int) -> bytes:
    length = _length(length)
    sponge = ByteSponge(rate, 24)
    _bytepad(sponge, rate, b"KMAC", custom)
    _bytepad(sponge, rate, key)
    sponge.update(message)
    return _finish(sponge, length, extendable)


def tuplehash(rate: int, extendable: bool, items: Sequence[BytesLike], custom: BytesLike, length: int) -> bytes:
    length = _length(length)
    sponge = ByteSponge(rate, 24)
    _bytepad(sponge, rate, b"TupleHash", custom)
    for item in items:
        _encode_string(sponge, item)
    return _finish(sponge, length, extendable)


def parallelhash(
    rate: int, extendable: bool, message: BytesLike, block_size: int, custom: BytesLike, length: int,
) -> bytes:
    length = _length(length)
    block_size = index(block_size)
    if not 1 <= block_size < 1 << 2040:
        raise ValueError("invalid ParallelHash block size")

    message = _input(message)
    sponge = ByteSponge(rate, 24)
    _bytepad(sponge, rate, b"ParallelHash", custom)
    sponge.update(_encode(block_size, left=True))
    chaining_length = 32 if rate == 168 else 64
    for offset in range(0, len(message), block_size):
        sponge.update(_xof(rate, 24, message[offset:offset + block_size], _SHAKE, chaining_length))
    blocks = (len(message) + block_size - 1) // block_size
    sponge.update(_encode(blocks))
    return _finish(sponge, length, extendable)


def turboshake(rate: int, message: BytesLike, domain: int, length: int) -> bytes:
    length = _length(length, 1)
    domain = index(domain)
    if not 1 <= domain <= 0x7F:
        raise ValueError("invalid TurboSHAKE domain")
    return _xof(rate, 12, message, domain, length)


def kangaroo(rate: int, message: BytesLike, custom: BytesLike, length: int) -> bytes:
    length = _length(length, 1)
    message, custom = _input(message), _input(custom)
    suffix = _encode(len(custom), tree=True)
    parts = message, custom, memoryview(suffix)
    root = ByteSponge(rate, 12)
    if len(message) + len(custom) + len(suffix) <= _TREE_CHUNK:
        for part in parts:
            root.update(part)
        return root.reader(0x07).read(length)

    chaining_length = 32 if rate == 168 else 64
    node, remaining, leaves = root, _TREE_CHUNK, 0
    for part in parts:
        offset = 0
        while offset < len(part):
            if remaining == 0:
                if node is root:
                    root.update(_DIVIDER)
                else:
                    root.update(node.reader(0x0B).read(chaining_length))
                    leaves += 1
                node, remaining = ByteSponge(rate, 12), _TREE_CHUNK
            count = min(remaining, len(part) - offset)
            node.update(part[offset:offset + count])
            offset += count
            remaining -= count
    root.update(node.reader(0x0B).read(chaining_length))
    root.update(_encode(leaves + 1, tree=True))
    root.update(_TERMINATOR)
    return root.reader(0x06).read(length)
