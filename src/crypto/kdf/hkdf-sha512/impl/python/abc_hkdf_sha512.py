"""hkdf-sha512 public API."""
from src.internal.providers.extended.python.core import hkdf as _hkdf


def derive(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return _hkdf("hkdf-sha512", ikm, salt, info, length)
