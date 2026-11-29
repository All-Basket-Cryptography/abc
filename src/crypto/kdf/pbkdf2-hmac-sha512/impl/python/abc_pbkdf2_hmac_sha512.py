"""pbkdf2-hmac-sha512 public API."""
from src.internal.providers.extended.python.core import pbkdf2 as _pbkdf2


def derive(password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    return _pbkdf2("pbkdf2-hmac-sha512", password, salt, iterations, length)
