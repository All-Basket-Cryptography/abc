"""AES128-GMAC public profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-mode-extensions.python.aes_mode_extensions")


def authenticate(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    return _provider.authenticate(19, key, nonce, aad)


def verify(key: bytes, nonce: bytes, aad: bytes, tag: bytes) -> bool:
    return _provider.verify(19, key, nonce, aad, tag)
