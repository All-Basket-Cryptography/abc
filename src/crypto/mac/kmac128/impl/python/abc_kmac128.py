"""kmac128 public API."""

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, kmac as _compute


def authenticate(key: BytesLike, message: BytesLike, custom: BytesLike, length: int) -> bytes:
    return _compute(168, False, key, message, custom, length)
