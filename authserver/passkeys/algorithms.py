"""
The signature algorithms passkeys may use. See section 3.5 of .agent-docs/passkeys/implementation-plan.rst.
"""
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Set

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, SECP384R1, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from webauthn.helpers import decode_credential_public_key, decoded_public_key_to_cryptography
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import WebAuthnException


class InvalidPasskeyKey(Exception):
    pass


@dataclass(frozen=True)
class PasskeyAlgorithm:
    name: str
    cose: COSEAlgorithmIdentifier
    label: str
    # legacy algorithms still work; "passkeys algorithms" counts the users who depend on them
    legacy: bool
    matches_key: Callable[[Any], bool]


def _is_curve(curve: type) -> Callable[[Any], bool]:
    return lambda key: isinstance(key, EllipticCurvePublicKey) and isinstance(key.curve, curve)


def _is_type(key_type: type) -> Callable[[Any], bool]:
    return lambda key: isinstance(key, key_type)


# In order of preference: authenticators use the first one they support.
ALGORITHMS = [
    PasskeyAlgorithm("ML-DSA-44", COSEAlgorithmIdentifier.ML_DSA_44, "Post-quantum", False,
                     _is_type(MLDSA44PublicKey)),
    PasskeyAlgorithm("ML-DSA-65", COSEAlgorithmIdentifier.ML_DSA_65, "Post-quantum", False,
                     _is_type(MLDSA65PublicKey)),
    PasskeyAlgorithm("ML-DSA-87", COSEAlgorithmIdentifier.ML_DSA_87, "Post-quantum", False,
                     _is_type(MLDSA87PublicKey)),
    PasskeyAlgorithm("ES384", COSEAlgorithmIdentifier.ECDSA_SHA_384, "Standard", False, _is_curve(SECP384R1)),
    PasskeyAlgorithm("EdDSA", COSEAlgorithmIdentifier.EDDSA, "Older", True, _is_type(Ed25519PublicKey)),
    PasskeyAlgorithm("ES256", COSEAlgorithmIdentifier.ECDSA_SHA_256, "Older", True, _is_curve(SECP256R1)),
    PasskeyAlgorithm("RS256", COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256, "Older", True,
                     _is_type(RSAPublicKey)),
]


def _get_disabled_names() -> Set[str]:
    known = {algorithm.name.upper() for algorithm in ALGORITHMS}
    disabled = {name.strip().upper() for name in settings.PASSKEY_DISABLED_ALGORITHMS if name.strip()}
    unknown = disabled - known
    if unknown:
        raise ImproperlyConfigured("PASSKEY_DISABLED_ALGORITHMS contains unknown algorithms: %s. Known algorithms: %s" %
                                   (", ".join(sorted(unknown)), ", ".join(a.name for a in ALGORITHMS)))
    if disabled == known:
        raise ImproperlyConfigured("PASSKEY_DISABLED_ALGORITHMS disables all algorithms. To switch off passkeys, "
                                   "disable them on each domain instead.")
    return disabled


def check_settings() -> None:
    _get_disabled_names()


def get_enabled_algorithms() -> List[PasskeyAlgorithm]:
    disabled = _get_disabled_names()
    return [algorithm for algorithm in ALGORITHMS if algorithm.name.upper() not in disabled]


def get_enabled_cose_ids() -> List[COSEAlgorithmIdentifier]:
    return [algorithm.cose for algorithm in get_enabled_algorithms()]


def get_algorithm(cose: int) -> Optional[PasskeyAlgorithm]:
    return next((algorithm for algorithm in ALGORITHMS if algorithm.cose == cose), None)


def is_enabled(cose: int) -> bool:
    return cose in get_enabled_cose_ids()


def identify_public_key(public_key: bytes) -> PasskeyAlgorithm:
    """
    The algorithm of a COSE-encoded public key. ES256 and ES384 only name the hash and py_webauthn doesn't compare
    it with the curve, so this checks the key itself.

    :raises InvalidPasskeyKey: if the key is malformed or doesn't belong to its algorithm
    """
    try:
        decoded = decode_credential_public_key(public_key)
        key = decoded_public_key_to_cryptography(decoded)
    except (WebAuthnException, UnsupportedAlgorithm, ValueError, TypeError) as e:
        raise InvalidPasskeyKey("The public key can't be read") from e

    algorithm = get_algorithm(decoded.alg)
    if algorithm is None or not algorithm.matches_key(key):
        raise InvalidPasskeyKey("The public key doesn't match its algorithm %s" % decoded.alg)
    return algorithm
