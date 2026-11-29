"""kbkdf-kmac128 public API."""

from importlib import import_module

_core = import_module("src.internal.providers.key-derivation.python.core")
BytesLike = _core.BytesLike


def derive(key: BytesLike, label: BytesLike, context: BytesLike, length: int) -> bytes:
    return _core.kmac_derive(168, 16, key, label, context, length)
