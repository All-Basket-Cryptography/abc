"""aes192 public API."""
from src.internal.providers.extended.python.core import aes_block as _aes_block


def encrypt(key: bytes, block: bytes) -> bytes:
    return _aes_block("aes192", key, block)


def decrypt(key: bytes, block: bytes) -> bytes:
    return _aes_block("aes192", key, block, decrypt=True)
