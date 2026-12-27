"""
A software authenticator, so tests can register passkeys and log in with them without a browser.
"""
import hashlib
import json
import secrets
from typing import Any, Dict, Optional

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url


FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_BACKUP_ELIGIBLE = 0x08
FLAG_BACKUP_STATE = 0x10
FLAG_ATTESTED_CREDENTIAL = 0x40

COSE_IDS = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50, "ES384": -35, "EdDSA": -8, "ES256": -7,
            "RS256": -257}


def _int_bytes(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


class SoftAuthenticator:
    """
    Holds one passkey.

    :param algorithm: the algorithm of the key
    :param claimed_algorithm: the algorithm the authenticator says the key has, if it lies
    """
    def __init__(self, origin: str, algorithm: str = "ES256", claimed_algorithm: Optional[str] = None,
                 synced: bool = False, sign_count: int = 0) -> None:
        self.origin = origin
        self.algorithm = algorithm
        self.cose_id = COSE_IDS[claimed_algorithm or algorithm]
        self.flags = FLAG_USER_PRESENT | FLAG_USER_VERIFIED
        if synced:
            self.flags |= FLAG_BACKUP_ELIGIBLE | FLAG_BACKUP_STATE
        self.sign_count = sign_count
        self.credential_id = secrets.token_bytes(32)
        self.rp_id = ""
        self.user_handle = b""
        self.key = self._create_key()  # type: Any

    def _create_key(self) -> Any:
        if self.algorithm.startswith("ML-DSA"):
            return {
                "ML-DSA-44": mldsa.MLDSA44PrivateKey,
                "ML-DSA-65": mldsa.MLDSA65PrivateKey,
                "ML-DSA-87": mldsa.MLDSA87PrivateKey,
            }[self.algorithm].generate()
        if self.algorithm == "EdDSA":
            return ed25519.Ed25519PrivateKey.generate()
        if self.algorithm == "RS256":
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return ec.generate_private_key(ec.SECP384R1() if self.algorithm == "ES384" else ec.SECP256R1())

    def get_public_key(self) -> bytes:
        public_key = self.key.public_key()
        cose = {3: self.cose_id}  # type: Dict[int, Any]
        if self.algorithm.startswith("ML-DSA"):
            cose.update({1: 7, -1: public_key.public_bytes_raw()})
        elif self.algorithm == "EdDSA":
            cose.update({1: 1, -1: 6, -2: public_key.public_bytes_raw()})
        elif self.algorithm == "RS256":
            numbers = public_key.public_numbers()
            cose.update({1: 3, -1: _int_bytes(numbers.n, 256), -2: _int_bytes(numbers.e, 3)})
        else:
            numbers = public_key.public_numbers()
            curve, length = (2, 48) if self.algorithm == "ES384" else (1, 32)
            cose.update({1: 2, -1: curve, -2: _int_bytes(numbers.x, length), -3: _int_bytes(numbers.y, length)})
        return cbor2.dumps(cose)

    def _sign(self, data: bytes) -> bytes:
        if self.algorithm == "RS256":
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        if self.algorithm in ("ES256", "ES384"):
            return self.key.sign(data, ec.ECDSA(hashes.SHA384() if self.cose_id == -35 else hashes.SHA256()))
        return self.key.sign(data)

    def _client_data(self, ceremony: str, challenge: str) -> bytes:
        return json.dumps({"type": ceremony, "challenge": challenge, "origin": self.origin,
                           "crossOrigin": False}).encode("utf-8")

    def _authenticator_data(self, flags: int) -> bytes:
        return hashlib.sha256(self.rp_id.encode("utf-8")).digest() + bytes([flags]) + _int_bytes(self.sign_count, 4)

    def register(self, options: Dict[str, Any]) -> Dict[str, Any]:
        self.rp_id = options["rp"]["id"]
        self.user_handle = base64url_to_bytes(options["user"]["id"])
        authenticator_data = (
            self._authenticator_data(self.flags | FLAG_ATTESTED_CREDENTIAL) + bytes(16) +
            _int_bytes(len(self.credential_id), 2) + self.credential_id + self.get_public_key()
        )
        return self._credential({
            "clientDataJSON": bytes_to_base64url(self._client_data("webauthn.create", options["challenge"])),
            "attestationObject": bytes_to_base64url(
                cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": authenticator_data})),
            "transports": ["internal", "hybrid"],
        })

    def authenticate(self, options: Dict[str, Any]) -> Dict[str, Any]:
        client_data = self._client_data("webauthn.get", options["challenge"])
        authenticator_data = self._authenticator_data(self.flags)
        return self._credential({
            "clientDataJSON": bytes_to_base64url(client_data),
            "authenticatorData": bytes_to_base64url(authenticator_data),
            "signature": bytes_to_base64url(self._sign(authenticator_data + hashlib.sha256(client_data).digest())),
            "userHandle": bytes_to_base64url(self.user_handle),
        })

    def _credential(self, response: Dict[str, Any]) -> Dict[str, Any]:
        credential_id = bytes_to_base64url(self.credential_id)
        return {"id": credential_id, "rawId": credential_id, "type": "public-key", "response": response}
