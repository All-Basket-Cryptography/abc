"""Python AES mode compositions backed by the cryptography provider."""

import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import cmac, keywrap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESSIV


_BLOCK = 16
_MAX_INPUT = 2**31 - 1 - 32
_MAX_XTS = 16 * 2**20
_PROFILES = (
    ("cbc", 16), ("cbc", 24), ("cbc", 32),
    ("ctr", 16), ("ctr", 24), ("ctr", 32),
    ("cmac", 16), ("cmac", 24), ("cmac", 32),
    ("siv", 16), ("siv", 24), ("siv", 32),
    ("kw", 16), ("kw", 24), ("kw", 32),
    ("kwp", 16), ("kwp", 24), ("kwp", 32),
    ("xts", 16), ("xts", 32),
)
_OVERHEAD = {"siv": 16, "kw": 8, "kwp": 15}
_CONTEXT_BYTES = {"cbc": _BLOCK, "ctr": _BLOCK, "xts": _BLOCK}
_BLOCK_MODE = {"cbc": modes.CBC, "ctr": modes.CTR, "xts": modes.XTS}


def _profile(number, key, context, data, opening):
    if type(number) is not int or not 1 <= number <= len(_PROFILES):
        raise ValueError("Unknown AES mode")
    if not all(isinstance(value, bytes) for value in (key, context, data)):
        raise TypeError("Expected immutable bytes")
    mode, width = _PROFILES[number - 1]
    key_length = 2 * width if mode in ("siv", "xts") else width
    if len(key) != key_length:
        raise ValueError("Wrong AES key length")
    overhead = _OVERHEAD.get(mode, 0) if opening else 0
    if len(context) > _MAX_INPUT or len(data) > _MAX_INPUT + overhead:
        raise ValueError("AES input exceeds profile limit")
    if mode != "siv" and len(context) != _CONTEXT_BYTES.get(mode, 0):
        raise ValueError("Wrong AES context length")

    length = len(data)
    if mode == "cbc" and (not length or length % _BLOCK):
        raise ValueError("Expected complete CBC blocks")
    if mode == "ctr" and length > _BLOCK:
        last = int.from_bytes(context, "big") + (length - 1) // _BLOCK
        if last >= 2**128:
            raise ValueError("AES-CTR counter would wrap")
    if mode == "cmac" and opening:
        raise ValueError("CMAC has no opening operation")
    if mode == "siv" and opening and length < _BLOCK:
        raise ValueError("Truncated AES-SIV packet")
    if mode == "kw" and (length < (24 if opening else 16) or length % 8):
        raise ValueError("Invalid AES-KW length")
    if mode == "kwp" and ((length < 16 or length % 8) if opening else not length):
        raise ValueError("Invalid AES-KWP length")
    if mode == "xts":
        if not _BLOCK <= length <= _MAX_XTS:
            raise ValueError("Invalid XTS data unit length")
        if hmac.compare_digest(key[:width], key[width:]):
            raise ValueError("AES-XTS requires two distinct keys")
    return mode


def _operate(number, key, context, data, *, opening):
    mode = _profile(number, key, context, data, opening)
    if mode == "cmac":
        engine = cmac.CMAC(algorithms.AES(key))
        engine.update(data)
        return engine.finalize()
    if mode == "siv":
        engine = AESSIV(key)
        try:
            return engine.decrypt(data, [context]) if opening else engine.encrypt(data, [context])
        except InvalidTag as error:
            raise ValueError("AES-SIV authentication failed") from error
    if mode in ("kw", "kwp"):
        try:
            if mode == "kw":
                return keywrap.aes_key_unwrap(key, data) if opening else keywrap.aes_key_wrap(key, data)
            result = (keywrap.aes_key_unwrap_with_padding(key, data) if opening
                      else keywrap.aes_key_wrap_with_padding(key, data))
            if opening and len(result) > _MAX_INPUT:
                raise ValueError("Unwrapped key exceeds profile limit")
            return result
        except keywrap.InvalidUnwrap as error:
            raise ValueError("AES wrapped key authentication failed") from error

    engine = Cipher(algorithms.AES(key), _BLOCK_MODE[mode](context))
    transform = engine.decryptor() if opening else engine.encryptor()
    return transform.update(data) + transform.finalize()


def seal(number: int, key: bytes, context: bytes, data: bytes) -> bytes:
    """Encrypt, wrap, or authenticate under the indicated profile."""
    return _operate(number, key, context, data, opening=False)


def open(number: int, key: bytes, context: bytes, data: bytes) -> bytes:
    """Decrypt or unwrap according to the indicated profile."""
    return _operate(number, key, context, data, opening=True)
