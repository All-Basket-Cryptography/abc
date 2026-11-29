"""AES192-CBC-CS2 public profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-mode-extensions.python.aes_mode_extensions")


def seal(key: bytes, iv: bytes, input: bytes) -> bytes:
    return _provider.seal(14, key, iv, input)


def open(key: bytes, iv: bytes, input: bytes) -> bytes:
    return _provider.open(14, key, iv, input)
