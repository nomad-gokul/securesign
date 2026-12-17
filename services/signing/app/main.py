"""SecureSign signing service: ECDSA document signatures, verification and an audit chain."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from typing import Iterator

import jwt
from cryptography.hazmat.primitives import serialization
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import audit
from .config import Settings
from .crypto import ALGORITHM, KeyVault, canonical_json, sha256_hex, sign, verify
from .db import AuditEntry, Signature, SigningKey, make_session_factory, new_id, utcnow
from .http import RateLimitMiddleware, SecurityHeadersMiddleware, SlidingWindowRateLimiter

RECEIPT_MAX_BYTES = 64 * 1024


@dataclass
class Principal:
    user_id: str
    username: str


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_bytes: int):
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next) -> Response:
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > self.max_bytes:
            return JSONResponse({"detail": "File too large."}, status_code=413)
        return await call_next(request)


class TokenVerifier:
    """Verifies ES256 access tokens issued by the auth service (via its JWKS)."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._static_key = None
        self._jwks = None
        self._lock = threading.Lock()
        if settings.auth_public_key_pem:
            self._static_key = serialization.load_pem_public_key(
                settings.auth_public_key_pem.replace("\\n", "\n").encode()
            )

    def _key_for(self, token: str):
        if self._static_key is not None:
            return self._static_key
        with self._lock:
            if self._jwks is None:
                # Generous timeout: on free hosting the auth service may be waking from sleep.
                self._jwks = jwt.PyJWKClient(
                    self.settings.auth_jwks_url, cache_keys=True, lifespan=300, timeout=60
                )
        return self._jwks.get_signing_key_from_jwt(token).key

    def verify(self, token: str) -> Principal:
        claims = jwt.decode(
            token,
            self._key_for(token),
            algorithms=["ES256"],
            audience=self.settings.jwt_audience,
            issuer=self.settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
        return Principal(user_id=str(claims["sub"]), username=str(claims.get("name", "unknown")))


def _safe_filename(name: str | None) -> str:
    base = os.path.basename((name or "document").replace("\\", "/")).strip() or "document"
    return "".join(ch for ch in base if ch.isprintable())[:255]


def _receipt(record: Signature, key: SigningKey) -> dict:
    return {
        "receipt_version": 1,
        "algorithm": ALGORITHM,
        "payload": json.loads(record.payload),
        "signature": record.signature_b64,
        "public_key_pem": key.public_key_pem,
    }


def _summary(record: Signature) -> dict:
    return {
        "signature_id": record.id,
        "document_name": record.filename,
        "document_sha256": record.sha256,
        "size": record.size,
        "signer_name": record.signer_name,
        "key_id": record.key_id,
        "signed_at": record.signed_at.isoformat() + "Z",
    }


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    session_factory = make_session_factory(settings.database_url)
    vault = KeyVault(settings.load_kek())
    verifier = TokenVerifier(settings)

    app = FastAPI(
        title="SecureSign Signing Service",
        version="1.0.0",
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        limiter=SlidingWindowRateLimiter(settings.rate_limit_per_minute),
        prefix="/documents/",
        trust_proxy=settings.trust_proxy_headers,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + RECEIPT_MAX_BYTES + 16_384)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
        max_age=600,
    )
    app.state.settings = settings
    app.state.session_factory = session_factory

    def get_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def principal(authorization: str | None = Header(default=None)) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token")
        try:
            return verifier.verify(authorization[7:].strip())
        except Exception:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")

    async def read_upload(upload: UploadFile, limit: int) -> bytes:
        data = await upload.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, "File too large")
        return data

    def key_for_user(db: Session, user: Principal) -> SigningKey:
        key = db.scalar(select(SigningKey).where(SigningKey.user_id == user.user_id))
        if key is None:
            key_id = new_id()
            public_pem, wrapped = vault.generate(key_id)
            key = SigningKey(id=key_id, user_id=user.user_id, public_key_pem=public_pem, private_key_enc=wrapped)
            db.add(key)
            db.commit()
            audit.append(db, user.username, "key.created", {"key_id": key_id})
        return key

    # ------------------------------------------------------------ health / keys
    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "service": "signing"}

    @app.get("/keys/{key_id}")
    def public_key(key_id: str, db: Session = Depends(get_db)) -> dict:
        key = db.get(SigningKey, key_id)
        if key is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown key")
        return {"key_id": key.id, "algorithm": ALGORITHM, "public_key_pem": key.public_key_pem}

    # ------------------------------------------------------------ signing
    @app.post("/documents/sign")
    async def sign_document(
        file: UploadFile = File(...),
        user: Principal = Depends(principal),
        db: Session = Depends(get_db),
    ) -> dict:
        data = await read_upload(file, settings.max_upload_bytes)
        if not data:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "File is empty")
        key = key_for_user(db, user)
        record_id = new_id()
        signed_at = utcnow()
        payload = {
            "v": 1,
            "signature_id": record_id,
            "document_name": _safe_filename(file.filename),
            "document_sha256": sha256_hex(data),
            "size": len(data),
            "signer_id": user.user_id,
            "signer_name": user.username,
            "key_id": key.id,
            "signed_at": signed_at.isoformat() + "Z",
        }
        signature = sign(vault.unwrap(key.id, key.private_key_enc), canonical_json(payload))
        record = Signature(
            id=record_id,
            user_id=user.user_id,
            signer_name=user.username,
            filename=payload["document_name"],
            sha256=payload["document_sha256"],
            size=len(data),
            key_id=key.id,
            signed_at=signed_at,
            payload=canonical_json(payload).decode(),
            signature_b64=signature,
        )
        db.add(record)
        db.commit()
        audit.append(
            db,
            user.username,
            "document.signed",
            {"signature_id": record_id, "sha256": payload["document_sha256"], "name": payload["document_name"]},
        )
        return _receipt(record, key)

    @app.post("/documents/verify")
    async def verify_document(
        file: UploadFile = File(...),
        receipt: UploadFile | None = File(default=None),
        db: Session = Depends(get_db),
    ) -> dict:
        data = await read_upload(file, settings.max_upload_bytes)
        digest = sha256_hex(data)
        result: dict

        if receipt is not None:
            try:
                parsed = json.loads(await read_upload(receipt, RECEIPT_MAX_BYTES))
                payload = parsed["payload"]
                signature_b64 = str(parsed["signature"])
                if not isinstance(payload, dict):
                    raise ValueError
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "Receipt is not valid JSON")

            # Trust the server's key registry, never a key embedded in the receipt.
            key = db.get(SigningKey, str(payload.get("key_id", "")))
            record = db.get(Signature, str(payload.get("signature_id", "")))
            authentic = (
                key is not None
                and record is not None
                and record.signature_b64 == signature_b64
                and verify(key.public_key_pem, canonical_json(payload), signature_b64)
            )
            if not authentic:
                result = {"status": "invalid_receipt", "message": "Receipt signature is not authentic."}
            elif payload.get("document_sha256") != digest:
                result = {
                    "status": "tampered",
                    "message": "The document was modified after it was signed.",
                    "signatures": [_summary(record)],
                }
            else:
                result = {"status": "valid", "message": "Signature is valid.", "signatures": [_summary(record)]}
        else:
            matches = []
            for record in db.scalars(select(Signature).where(Signature.sha256 == digest)):
                key = db.get(SigningKey, record.key_id)
                if key and verify(key.public_key_pem, record.payload.encode(), record.signature_b64):
                    matches.append(_summary(record))
            if matches:
                result = {"status": "valid", "message": f"Signed by {len(matches)} signer(s).", "signatures": matches}
            else:
                result = {
                    "status": "not_found",
                    "message": "No signature matches this exact document. It may have been altered.",
                    "signatures": [],
                }

        result["document_sha256"] = digest
        audit.append(db, "public", "document.verified", {"sha256": digest, "status": result["status"]})
        return result

    @app.get("/documents")
    def my_documents(user: Principal = Depends(principal), db: Session = Depends(get_db)) -> dict:
        rows = db.scalars(
            select(Signature).where(Signature.user_id == user.user_id).order_by(Signature.signed_at.desc())
        ).all()
        return {"documents": [_summary(r) for r in rows]}

    @app.get("/documents/{signature_id}/receipt")
    def get_receipt(signature_id: str, user: Principal = Depends(principal), db: Session = Depends(get_db)) -> dict:
        record = db.get(Signature, signature_id)
        if record is None or record.user_id != user.user_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
        return _receipt(record, db.get(SigningKey, record.key_id))

    # ------------------------------------------------------------ audit
    @app.get("/audit")
    def my_audit(user: Principal = Depends(principal), db: Session = Depends(get_db)) -> dict:
        rows = db.scalars(
            select(AuditEntry).where(AuditEntry.actor == user.username).order_by(AuditEntry.seq.desc()).limit(100)
        ).all()
        return {"entries": [audit.to_dict(r) for r in rows]}

    @app.get("/audit/verify")
    def audit_verify(db: Session = Depends(get_db)) -> dict:
        return audit.verify_chain(db)

    return app
