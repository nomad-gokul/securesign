"""Runtime configuration for the signing service."""

from __future__ import annotations

import base64
import logging
import os
from dataclasses import dataclass, field

log = logging.getLogger("securesign.signing")


def _csv(value: str) -> list[str]:
    return [item.strip().rstrip("/") for item in value.split(",") if item.strip()]


def _normalise_db_url(url: str) -> str:
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


@dataclass
class Settings:
    environment: str = "development"
    database_url: str = "sqlite:///./signing.db"
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])

    # Access tokens are issued by the auth service; we only verify them.
    jwt_issuer: str = "securesign-auth"
    jwt_audience: str = "securesign"
    auth_jwks_url: str = "http://localhost:8000/.well-known/jwks.json"
    auth_public_key_pem: str | None = None  # optional static key (tests, air-gapped setups)

    # Master key that wraps every user's private signing key (envelope encryption).
    key_encryption_key: str | None = None

    max_upload_bytes: int = 5 * 1024 * 1024
    rate_limit_per_minute: int = 60
    trust_proxy_headers: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        return cls(
            environment=env.get("ENVIRONMENT", "development"),
            database_url=_normalise_db_url(env.get("DATABASE_URL", "sqlite:///./signing.db")),
            cors_origins=_csv(env.get("CORS_ORIGINS", "http://localhost:5173")),
            jwt_issuer=env.get("JWT_ISSUER", "securesign-auth"),
            jwt_audience=env.get("JWT_AUDIENCE", "securesign"),
            auth_jwks_url=env.get("AUTH_JWKS_URL", "http://localhost:8000/.well-known/jwks.json"),
            auth_public_key_pem=env.get("AUTH_PUBLIC_KEY_PEM") or None,
            key_encryption_key=env.get("KEY_ENCRYPTION_KEY") or None,
            max_upload_bytes=int(env.get("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))),
            rate_limit_per_minute=int(env.get("RATE_LIMIT_PER_MINUTE", "60")),
            trust_proxy_headers=env.get("TRUST_PROXY_HEADERS", "false").lower() == "true",
        )

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    def load_kek(self) -> bytes:
        if self.key_encryption_key:
            key = base64.b64decode(self.key_encryption_key)
            if len(key) != 32:
                raise ValueError("KEY_ENCRYPTION_KEY must decode to exactly 32 bytes")
            return key
        if self.is_production:
            raise RuntimeError("KEY_ENCRYPTION_KEY is required in production")
        log.warning("KEY_ENCRYPTION_KEY not set: using an ephemeral key (signing keys reset on restart)")
        return os.urandom(32)
