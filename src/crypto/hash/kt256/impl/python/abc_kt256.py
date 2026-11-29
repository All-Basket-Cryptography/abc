"""kt256 public API."""

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, kangaroo as _compute


def digest(message: BytesLike, custom: BytesLike, length: int) -> bytes:
    return _compute(136, message, custom, length)
