"""aes256-ccm public API."""
from importlib import import_module

_backend = import_module("src.internal.providers.aes-aead.python.core")


def seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    return _backend.seal("aes256-ccm", key, nonce, aad, plaintext)


def open_authenticated(key: bytes, nonce: bytes, aad: bytes, packet: bytes) -> bytes | None:
    return _backend.open_authenticated("aes256-ccm", key, nonce, aad, packet)
