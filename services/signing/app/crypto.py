"""Document hashing, ECDSA P-256 signing and envelope encryption of private keys."""

from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALGORITHM = "ECDSA_P256_SHA256"


def canonical_json(data: dict) -> bytes:
    """Deterministic serialisation so the exact signed bytes can be rebuilt anywhere."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class KeyVault:
    """Wraps per-user private keys with AES-256-GCM under a master key (KEK).

    The key id is bound in as associated data, so a wrapped key copied onto a
    different record will fail to decrypt.
    """

    def __init__(self, kek: bytes):
        self._aead = AESGCM(kek)

    def generate(self, key_id: str) -> tuple[str, bytes]:
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        der = private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        nonce = os.urandom(12)
        return public_pem, nonce + self._aead.encrypt(nonce, der, key_id.encode())

    def unwrap(self, key_id: str, blob: bytes) -> ec.EllipticCurvePrivateKey:
        der = self._aead.decrypt(blob[:12], blob[12:], key_id.encode())
        key = serialization.load_der_private_key(der, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("stored key is not an EC private key")
        return key


def sign(private_key: ec.EllipticCurvePrivateKey, payload: bytes) -> str:
    return base64.b64encode(private_key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()


def verify(public_pem: str, payload: bytes, signature_b64: str) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_pem.encode())
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False
        public_key.verify(base64.b64decode(signature_b64, validate=True), payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
