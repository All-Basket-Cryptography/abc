"""Public verification for rsa4096-pss-sha512."""

from importlib import import_module

_provider = import_module("src.internal.providers.signature-verification.python.signature_verification")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    return _provider.verify(14, public_key, message, signature)
