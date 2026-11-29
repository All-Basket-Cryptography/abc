"""turboshake256 public API."""

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, turboshake as _compute


def digest(message: BytesLike, domain: int, length: int) -> bytes:
    return _compute(136, message, domain, length)
