"""Token issuing, secret encryption, rate limiting and HTTP hardening helpers."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jwt.algorithms import ECAlgorithm
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .config import Settings
from .db import RefreshToken, User, utcnow


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class SecretBox:
    """AES-256-GCM envelope for secrets stored at rest (e.g. TOTP seeds)."""

    def __init__(self, key: bytes):
        self._aead = AESGCM(key)

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, plaintext, context)

    def open(self, blob: bytes, context: bytes) -> bytes:
        return self._aead.decrypt(blob[:12], blob[12:], context)


class TokenService:
    """Issues ES256 access tokens and rotating, single-use refresh tokens."""

    def __init__(self, settings: Settings, private_key: ec.EllipticCurvePrivateKey):
        self.settings = settings
        self._private_key = private_key
        self.public_key = private_key.public_key()
        der = self.public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.kid = b64url(hashlib.sha256(der).digest())[:16]

    # Access tokens -------------------------------------------------------
    def issue_access_token(self, user: User, method: str) -> str:
        now = int(time.time())
        claims = {
            "iss": self.settings.jwt_issuer,
            "aud": self.settings.jwt_audience,
            "sub": user.id,
            "name": user.username,
            "amr": [method],
            "iat": now,
            "nbf": now,
            "exp": now + self.settings.access_token_ttl,
            "jti": secrets.token_hex(8),
        }
        return jwt.encode(claims, self._private_key, algorithm="ES256", headers={"kid": self.kid})

    def decode_access_token(self, token: str) -> dict:
        return jwt.decode(
            token,
            self.public_key,
            algorithms=["ES256"],  # pinned: never accept "none" or HS* downgrades
            audience=self.settings.jwt_audience,
            issuer=self.settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )

    def jwks(self) -> dict:
        jwk = ECAlgorithm.to_jwk(self.public_key, as_dict=True)
        jwk.update({"kid": self.kid, "use": "sig", "alg": "ES256"})
        return {"keys": [jwk]}

    # Refresh tokens ------------------------------------------------------
    def issue_refresh_token(self, db: Session, user_id: str, family_id: str | None = None) -> str:
        raw = secrets.token_urlsafe(48)
        db.add(
            RefreshToken(
                user_id=user_id,
                token_hash=sha256_hex(raw),
                family_id=family_id or secrets.token_hex(16),
                expires_at=utcnow() + timedelta(seconds=self.settings.refresh_token_ttl),
            )
        )
        return raw

    def rotate_refresh_token(self, db: Session, raw: str) -> tuple[str, str] | None:
        """Exchange a refresh token for a new one. Returns (user_id, new_token).

        A refresh token that is presented twice means it was stolen or replayed,
        so the whole token family is revoked (refresh-token reuse detection).
        """
        record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw)))
        if record is None or record.revoked:
            return None
        if record.used:
            self.revoke_family(db, record.family_id)
            db.commit()
            return None
        if record.expires_at < utcnow():
            return None
        record.used = True
        new_raw = self.issue_refresh_token(db, record.user_id, record.family_id)
        db.commit()
        return record.user_id, new_raw

    def revoke_family(self, db: Session, family_id: str) -> None:
        db.execute(
            update(RefreshToken).where(RefreshToken.family_id == family_id).values(revoked=True)
        )

    def revoke_by_token(self, db: Session, raw: str) -> None:
        record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw)))
        if record is not None:
            self.revoke_family(db, record.family_id)
            db.commit()


class SlidingWindowRateLimiter:
    """In-memory per-client limiter for sensitive endpoints (one process)."""

    def __init__(self, limit: int, window_seconds: float = 60.0):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> float | None:
        """Record a hit. Returns None if allowed, else seconds until retry."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return self.window - (now - hits[0])
            hits.append(now)
            return None


def client_ip(request: Request, trust_proxy: bool) -> str:
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter: SlidingWindowRateLimiter, prefix: str, trust_proxy: bool):
        super().__init__(app)
        self.limiter = limiter
        self.prefix = prefix
        self.trust_proxy = trust_proxy

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method == "POST" and request.url.path.startswith(self.prefix):
            retry = self.limiter.check(client_ip(request, self.trust_proxy))
            if retry is not None:
                return JSONResponse(
                    {"detail": "Too many requests, slow down."},
                    status_code=429,
                    headers={"Retry-After": str(max(1, int(retry)))},
                )
        return await call_next(request)


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_bytes: int):
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next) -> Response:
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > self.max_bytes:
            return JSONResponse({"detail": "Request body too large."}, status_code=413)
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Defensive headers for a JSON-only API."""

    HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Cache-Control": "no-store",
        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    }

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        for name, value in self.HEADERS.items():
            response.headers.setdefault(name, value)
        return response
