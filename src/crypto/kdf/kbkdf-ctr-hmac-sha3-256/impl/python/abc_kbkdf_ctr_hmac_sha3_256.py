"""kbkdf-ctr-hmac-sha3-256 public API."""

from importlib import import_module

_core = import_module("src.internal.providers.key-derivation.python.core")
BytesLike = _core.BytesLike


def derive(key: BytesLike, fixed_info: BytesLike, length: int) -> bytes:
    return _core.counter_hmac("sha3_256", key, fixed_info, length)
