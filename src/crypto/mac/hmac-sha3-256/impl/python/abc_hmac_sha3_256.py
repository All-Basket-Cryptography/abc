"""hmac-sha3-256 public API."""
from src.internal.providers.extended.python.core import authenticate as _authenticate


def authenticate(key: bytes, input: bytes) -> bytes:
    return _authenticate("hmac-sha3-256", key, input)
