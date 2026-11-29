"""Fixed-profile public-key signature verification through PyCA cryptography."""

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


_RSA_PROFILES = (
    (256, hashes.SHA256, False), (256, hashes.SHA384, False), (256, hashes.SHA512, False),
    (256, hashes.SHA256, True), (256, hashes.SHA384, True), (256, hashes.SHA512, True),
    (384, hashes.SHA256, False), (384, hashes.SHA384, False), (384, hashes.SHA512, False),
    (384, hashes.SHA256, True), (384, hashes.SHA384, True), (384, hashes.SHA512, True),
    (512, hashes.SHA256, False), (512, hashes.SHA512, True),
)
_EC_PROFILES = (
    (48, hashes.SHA256, ec.SECP384R1), (48, hashes.SHA384, ec.SECP384R1),
    (48, hashes.SHA512, ec.SECP384R1), (66, hashes.SHA512, ec.SECP521R1),
    (32, hashes.SHA256, ec.SECP256K1), (32, hashes.SHA384, ec.SECP256R1),
)


def _verify_rsa(profile, public_key: bytes, message: bytes, signature: bytes) -> bool:
    width, digest, use_pss = profile
    if (
        len(public_key) != width or len(signature) != width
        or not (public_key[0] & 0x80) or not (public_key[-1] & 1)
    ):
        return False
    key = rsa.RSAPublicNumbers(65537, int.from_bytes(public_key, "big")).public_key()
    algorithm = digest()
    scheme = (
        padding.PSS(mgf=padding.MGF1(algorithm), salt_length=algorithm.digest_size)
        if use_pss else padding.PKCS1v15()
    )
    key.verify(signature, message, scheme, algorithm)
    return True


def _verify_ec(profile, public_key: bytes, message: bytes, signature: bytes) -> bool:
    width, digest, curve = profile
    if len(public_key) != 1 + 2 * width or public_key[0] != 4 or len(signature) != 2 * width:
        return False
    key = ec.EllipticCurvePublicKey.from_encoded_point(curve(), public_key)
    r = int.from_bytes(signature[:width], "big")
    s = int.from_bytes(signature[width:], "big")
    key.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(digest()))
    return True


def verify(profile_id: int, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a fixed profile using raw public key, message and signature bytes."""
    if (
        type(profile_id) is not int or not (1 <= profile_id <= len(_RSA_PROFILES) + len(_EC_PROFILES))
        or not isinstance(public_key, bytes) or not isinstance(message, bytes)
        or not isinstance(signature, bytes) or len(message) > 0x7fffffff
    ):
        return False
    try:
        if profile_id <= len(_RSA_PROFILES):
            return _verify_rsa(_RSA_PROFILES[profile_id - 1], public_key, message, signature)
        return _verify_ec(_EC_PROFILES[profile_id - len(_RSA_PROFILES) - 1], public_key, message, signature)
    except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
        return False
