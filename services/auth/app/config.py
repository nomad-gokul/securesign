"""Runtime configuration for the auth service, read from environment variables."""

from __future__ import annotations

import base64
import logging
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger("securesign.auth")


def _csv(value: str) -> list[str]:
    return [item.strip().rstrip("/") for item in value.split(",") if item.strip()]


def _normalise_db_url(url: str) -> str:
    # Hosted Postgres providers usually hand out postgres:// or postgresql:// URLs;
    # SQLAlchemy needs the driver spelled out to use psycopg 3.
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


# Order of the NIST P-256 group.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def derive_p256_key(seed: bytes) -> ec.EllipticCurvePrivateKey:
    """Deterministically derive an EC P-256 private key from a 256-bit secret.

    HKDF-SHA256 expands the seed to 48 bytes; reducing that modulo (n - 1) and
    adding 1 gives a uniformly distributed scalar in [1, n - 1].
    """
    if len(seed) < 32:
        raise ValueError("JWT_KEY_SEED must decode to at least 32 bytes")
    okm = HKDF(algorithm=hashes.SHA256(), length=48, salt=None, info=b"securesign/jwt-es256/v1").derive(seed)
    scalar = int.from_bytes(okm, "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


@dataclass
class Settings:
    environment: str = "development"
    database_url: str = "sqlite:///./auth.db"

    # WebAuthn relying party
    rp_id: str = "localhost"
    rp_name: str = "SecureSign"
    expected_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])

    # Tokens
    jwt_issuer: str = "securesign-auth"
    jwt_audience: str = "securesign"
    access_token_ttl: int = 600  # 10 minutes
    refresh_token_ttl: int = 7 * 24 * 3600
    ceremony_ttl: int = 300

    # Secrets (PEM-encoded EC P-256 key, base64-encoded 32-byte AES key)
    jwt_private_key_pem: str | None = None
    # Alternative to a PEM: a random 256-bit secret (base64) from which the
    # P-256 key is derived. Useful on hosts that can generate secrets but not PEM keys.
    jwt_key_seed: str | None = None
    data_encryption_key: str | None = None

    # Abuse protection
    rate_limit_per_minute: int = 30
    trust_proxy_headers: bool = False
    max_body_bytes: int = 64 * 1024

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        origins = _csv(env.get("EXPECTED_ORIGINS", "http://localhost:5173"))
        return cls(
            environment=env.get("ENVIRONMENT", "development"),
            database_url=_normalise_db_url(env.get("DATABASE_URL", "sqlite:///./auth.db")),
            rp_id=env.get("RP_ID", "localhost"),
            rp_name=env.get("RP_NAME", "SecureSign"),
            expected_origins=origins,
            cors_origins=_csv(env.get("CORS_ORIGINS", ",".join(origins))),
            jwt_issuer=env.get("JWT_ISSUER", "securesign-auth"),
            jwt_audience=env.get("JWT_AUDIENCE", "securesign"),
            access_token_ttl=int(env.get("ACCESS_TOKEN_TTL", "600")),
            refresh_token_ttl=int(env.get("REFRESH_TOKEN_TTL", str(7 * 24 * 3600))),
            jwt_private_key_pem=env.get("JWT_PRIVATE_KEY_PEM") or None,
            jwt_key_seed=env.get("JWT_KEY_SEED") or None,
            data_encryption_key=env.get("DATA_ENCRYPTION_KEY") or None,
            rate_limit_per_minute=int(env.get("RATE_LIMIT_PER_MINUTE", "30")),
            trust_proxy_headers=env.get("TRUST_PROXY_HEADERS", "false").lower() == "true",
        )

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    def load_signing_key(self) -> ec.EllipticCurvePrivateKey:
        if self.jwt_private_key_pem:
            pem = self.jwt_private_key_pem.replace("\\n", "\n").encode()
            key = serialization.load_pem_private_key(pem, password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
                raise ValueError("JWT_PRIVATE_KEY_PEM must be an EC P-256 private key")
            return key
        if self.jwt_key_seed:
            return derive_p256_key(base64.b64decode(self.jwt_key_seed))
        if self.is_production:
            raise RuntimeError("JWT_PRIVATE_KEY_PEM or JWT_KEY_SEED is required in production")
        log.warning("JWT_PRIVATE_KEY_PEM not set: using an ephemeral key (tokens reset on restart)")
        return ec.generate_private_key(ec.SECP256R1())

    def load_data_key(self) -> bytes:
        if self.data_encryption_key:
            key = base64.b64decode(self.data_encryption_key)
            if len(key) != 32:
                raise ValueError("DATA_ENCRYPTION_KEY must decode to exactly 32 bytes")
            return key
        if self.is_production:
            raise RuntimeError("DATA_ENCRYPTION_KEY is required in production")
        log.warning("DATA_ENCRYPTION_KEY not set: using an ephemeral key")
        return os.urandom(32)
