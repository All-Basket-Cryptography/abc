"""Native Python AEAD wrappers with fixed profile parameters."""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

TAG_BYTES = 16
NONCE_BYTES = 12
_MAX_SIGNED = 2**31 - 1
_PROFILES = {
    "aes192-gcm": (24, _MAX_SIGNED - TAG_BYTES),
    "aes128-ccm": (16, 2**24 - 1),
    "aes192-ccm": (24, 2**24 - 1),
    "aes256-ccm": (32, 2**24 - 1),
}


def _operation(profile, key, nonce, aad, data, *, opening):
    key_length, limit = _PROFILES[profile]
    if not all(isinstance(value, bytes) for value in (key, nonce, aad, data)):
        raise TypeError("Expected immutable bytes")
    if len(key) != key_length or len(nonce) != NONCE_BYTES:
        raise ValueError(f"Expected a {key_length}-byte key and {NONCE_BYTES}-byte nonce")
    if len(aad) > _MAX_SIGNED or len(data) > limit + (TAG_BYTES if opening else 0):
        raise ValueError("AES AEAD input exceeds profile limit")
    return AESGCM(key) if profile == "aes192-gcm" else AESCCM(key, tag_length=TAG_BYTES)


def seal(profile, key, nonce, aad, plaintext):
    """Return ciphertext followed by a 16-byte tag."""
    return _operation(profile, key, nonce, aad, plaintext, opening=False).encrypt(nonce, plaintext, aad)


def open_authenticated(profile, key, nonce, aad, packet):
    """Return authenticated plaintext or None when the tag does not verify."""
    cipher = _operation(profile, key, nonce, aad, packet, opening=True)
    if len(packet) < TAG_BYTES:
        return None
    try:
        return cipher.decrypt(nonce, packet, aad)
    except InvalidTag:
        return None
