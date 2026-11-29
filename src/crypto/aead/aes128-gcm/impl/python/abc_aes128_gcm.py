"""aes128-gcm public API."""
from src.internal.providers.extended.python.core import seal, open_authenticated

__all__ = ["seal", "open_authenticated"]
