"""SP 800-232 Ascon hash and XOF using 64-bit little-endian words."""

from operator import index
from struct import Struct

from .keccak_profiles import BytesLike, _input

_WORD = Struct("<Q")
_MASK = (1 << 64) - 1
_ROUND_CONSTANTS = tuple(range(0xF0, 0x4A, -15))


def _rotate(word: int, direction: int) -> int:
    return (word >> direction) | ((word << (64 - direction)) & _MASK)


def _permute(state: list[int]) -> None:
    a, b, c, d, e = state
    for constant in _ROUND_CONSTANTS:
        c ^= constant
        a ^= e
        e ^= d
        c ^= b
        a, b, c, d, e = (
            a ^ (~b & c),
            b ^ (~c & d),
            c ^ (~d & e),
            d ^ (~e & a),
            e ^ (~a & b),
        )
        b ^= a
        a ^= e
        d ^= c
        c ^= _MASK
        a ^= _rotate(a, 19) ^ _rotate(a, 28)
        b ^= _rotate(b, 61) ^ _rotate(b, 39)
        c ^= _rotate(c, 1) ^ _rotate(c, 6)
        d ^= _rotate(d, 10) ^ _rotate(d, 17)
        e ^= _rotate(e, 7) ^ _rotate(e, 41)
    state[:] = a, b, c, d, e


def _initial(iv: int) -> tuple[int, ...]:
    state = [iv, 0, 0, 0, 0]
    _permute(state)
    return tuple(state)


_HASH_IV = _initial(0x0000080100CC0002)
_XOF_IV = _initial(0x0000080000CC0003)


def _digest(message: BytesLike, length: int, initial: tuple[int, ...]) -> bytes:
    message = _input(message)
    message = message.cast("B") if message.c_contiguous else memoryview(message.tobytes())
    state = list(initial)
    offset = 0
    while offset + 8 <= len(message):
        state[0] ^= _WORD.unpack_from(message, offset)[0]
        _permute(state)
        offset += 8
    tail = message[offset:]
    state[0] ^= int.from_bytes(tail, "little") | (1 << (8 * len(tail)))
    _permute(state)

    output = bytearray(length)
    offset = 0
    while offset + 8 <= length:
        if offset:
            _permute(state)
        _WORD.pack_into(output, offset, state[0])
        offset += 8
    if offset < length:
        if offset:
            _permute(state)
        output[offset:] = _WORD.pack(state[0])[:length - offset]
    return bytes(output)


def ascon_hash256(message: BytesLike) -> bytes:
    return _digest(message, 32, _HASH_IV)


def ascon_xof128(message: BytesLike, length: int) -> bytes:
    length = index(length)
    if length < 1:
        raise ValueError("invalid Ascon-XOF128 output length")
    return _digest(message, length, _XOF_IV)
