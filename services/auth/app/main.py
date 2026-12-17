"""SecureSign auth service: passkey (WebAuthn/FIDO2) sign-in, JWT sessions, TOTP fallback."""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import time
from datetime import timedelta
from typing import Any, Iterator

import pyotp
from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .config import Settings
from .db import Ceremony, Credential, User, make_session_factory, utcnow
from .security import (
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    SecretBox,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    TokenService,
)

log = logging.getLogger("securesign.auth")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
SUPPORTED_ALGS = [
    COSEAlgorithmIdentifier.ECDSA_SHA_256,
    COSEAlgorithmIdentifier.EDDSA,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
]


# ---------------------------------------------------------------- schemas
class RegisterOptionsIn(BaseModel):
    username: str
    display_name: str = Field(default="", max_length=64)

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip().lower()
        if not USERNAME_RE.match(value):
            raise ValueError("username must be 3-32 characters: letters, digits, _ . -")
        return value


class LoginOptionsIn(BaseModel):
    username: str | None = None


class CeremonyVerifyIn(BaseModel):
    ceremony_id: str = Field(max_length=36)
    credential: dict[str, Any]


class TotpCodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class TotpLoginIn(BaseModel):
    username: str = Field(max_length=32)
    code: str = Field(pattern=r"^\d{6}$")


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=256)


def _user_out(user: User, credential_count: int | None = None) -> dict:
    out = {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "totp_enabled": user.totp_enabled,
        "created_at": user.created_at.isoformat() + "Z",
    }
    if credential_count is not None:
        out["passkeys"] = credential_count
    return out


def _transports(raw: str) -> list[AuthenticatorTransport]:
    result = []
    for item in filter(None, raw.split(",")):
        try:
            result.append(AuthenticatorTransport(item))
        except ValueError:
            continue
    return result


# ---------------------------------------------------------------- app
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    session_factory = make_session_factory(settings.database_url)
    tokens = TokenService(settings, settings.load_signing_key())
    secrets_box = SecretBox(settings.load_data_key())
    limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute)

    app = FastAPI(
        title="SecureSign Auth Service",
        version="1.0.0",
        docs_url=None if settings.is_production else "/auth/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/auth/openapi.json",
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitMiddleware, limiter=limiter, prefix="/auth/", trust_proxy=settings.trust_proxy_headers
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
        max_age=600,
    )
    app.state.settings = settings
    app.state.tokens = tokens

    def get_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def current_user(
        authorization: str | None = Header(default=None), db: Session = Depends(get_db)
    ) -> User:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token")
        try:
            claims = tokens.decode_access_token(authorization[7:].strip())
        except Exception:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
        user = db.get(User, claims["sub"])
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown user")
        return user

    def session_response(db: Session, user: User, method: str) -> dict:
        refresh = tokens.issue_refresh_token(db, user.id)
        db.commit()
        return {
            "access_token": tokens.issue_access_token(user, method),
            "refresh_token": refresh,
            "token_type": "Bearer",  # nosec B105 - OAuth token type label, not a secret
            "expires_in": settings.access_token_ttl,
            "user": _user_out(user),
        }

    def take_ceremony(db: Session, ceremony_id: str, kind: str) -> Ceremony:
        ceremony = db.get(Ceremony, ceremony_id)
        if ceremony is None or ceremony.kind != kind or ceremony.used:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown or already used challenge")
        # Burn the challenge before verifying, so it can never be replayed.
        ceremony.used = True
        db.commit()
        if ceremony.expires_at < utcnow():
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Challenge expired, start again")
        return ceremony

    # ------------------------------------------------------------ health / keys
    @app.get("/auth/healthz")
    def healthz() -> dict:
        return {"status": "ok", "service": "auth"}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        return tokens.jwks()

    # ------------------------------------------------------------ registration
    @app.post("/auth/register/options")
    def register_options(body: RegisterOptionsIn, db: Session = Depends(get_db)) -> dict:
        if db.scalar(select(User).where(User.username == body.username)):
            raise HTTPException(status.HTTP_409_CONFLICT, "Username is already taken")
        handle = os.urandom(32)
        options = generate_registration_options(
            rp_id=settings.rp_id,
            rp_name=settings.rp_name,
            user_name=body.username,
            user_id=handle,
            user_display_name=body.display_name or body.username,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,  # discoverable passkey
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
            supported_pub_key_algs=SUPPORTED_ALGS,
            timeout=settings.ceremony_ttl * 1000,
        )
        ceremony = Ceremony(
            kind="register",
            challenge=options.challenge,
            username=body.username,
            display_name=body.display_name or body.username,
            webauthn_user_id=handle,
            expires_at=utcnow() + timedelta(seconds=settings.ceremony_ttl),
        )
        db.add(ceremony)
        db.commit()
        return {"ceremony_id": ceremony.id, "options": json.loads(options_to_json(options))}

    @app.post("/auth/register/verify")
    def register_verify(body: CeremonyVerifyIn, db: Session = Depends(get_db)) -> dict:
        ceremony = take_ceremony(db, body.ceremony_id, "register")
        try:
            verified = verify_registration_response(
                credential=body.credential,
                expected_challenge=ceremony.challenge,
                expected_rp_id=settings.rp_id,
                expected_origin=settings.expected_origins,
                supported_pub_key_algs=SUPPORTED_ALGS,
            )
        except Exception as exc:  # malformed or forged response
            log.info("registration rejected: %s", exc)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Passkey registration failed verification")

        if db.scalar(select(User).where(User.username == ceremony.username)):
            raise HTTPException(status.HTTP_409_CONFLICT, "Username is already taken")
        credential_id = bytes_to_base64url(verified.credential_id)
        if db.scalar(select(Credential).where(Credential.credential_id == credential_id)):
            raise HTTPException(status.HTTP_409_CONFLICT, "This passkey is already registered")

        user = User(
            username=ceremony.username,
            display_name=ceremony.display_name,
            webauthn_user_id=ceremony.webauthn_user_id,
        )
        db.add(user)
        db.flush()
        transports = body.credential.get("response", {}).get("transports") or []
        db.add(
            Credential(
                user_id=user.id,
                credential_id=credential_id,
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
                transports=",".join(str(t) for t in transports)[:256],
                device_type=str(getattr(verified.credential_device_type, "value", "")),
                backed_up=bool(verified.credential_backed_up),
            )
        )
        db.commit()
        return session_response(db, user, "webauthn")

    # ------------------------------------------------------------ login
    @app.post("/auth/login/options")
    def login_options(body: LoginOptionsIn, db: Session = Depends(get_db)) -> dict:
        allow: list[PublicKeyCredentialDescriptor] = []
        user_id = None
        if body.username:
            user = db.scalar(select(User).where(User.username == body.username.strip().lower()))
            if user is not None:
                user_id = user.id
                creds = db.scalars(select(Credential).where(Credential.user_id == user.id)).all()
                allow = [
                    PublicKeyCredentialDescriptor(
                        id=base64url_to_bytes(c.credential_id), transports=_transports(c.transports)
                    )
                    for c in creds
                ]
        # Unknown usernames get the same discoverable-credential options as an
        # empty username, so the endpoint does not reveal which accounts exist.
        options = generate_authentication_options(
            rp_id=settings.rp_id,
            allow_credentials=allow or None,
            user_verification=UserVerificationRequirement.PREFERRED,
            timeout=settings.ceremony_ttl * 1000,
        )
        ceremony = Ceremony(
            kind="login",
            challenge=options.challenge,
            user_id=user_id,
            expires_at=utcnow() + timedelta(seconds=settings.ceremony_ttl),
        )
        db.add(ceremony)
        db.commit()
        return {"ceremony_id": ceremony.id, "options": json.loads(options_to_json(options))}

    @app.post("/auth/login/verify")
    def login_verify(body: CeremonyVerifyIn, db: Session = Depends(get_db)) -> dict:
        ceremony = take_ceremony(db, body.ceremony_id, "login")
        failure = HTTPException(status.HTTP_401_UNAUTHORIZED, "Passkey sign-in failed")

        raw_id = str(body.credential.get("rawId") or body.credential.get("id") or "")
        credential = db.scalar(select(Credential).where(Credential.credential_id == raw_id))
        if credential is None:
            raise failure
        if ceremony.user_id and ceremony.user_id != credential.user_id:
            raise failure
        user = db.get(User, credential.user_id)

        user_handle = body.credential.get("response", {}).get("userHandle")
        if user_handle:
            try:
                if base64url_to_bytes(user_handle) != user.webauthn_user_id:
                    raise failure
            except HTTPException:
                raise
            except Exception:
                raise failure

        try:
            verified = verify_authentication_response(
                credential=body.credential,
                expected_challenge=ceremony.challenge,
                expected_rp_id=settings.rp_id,
                expected_origin=settings.expected_origins,
                credential_public_key=credential.public_key,
                credential_current_sign_count=credential.sign_count,
            )
        except Exception as exc:  # bad signature, wrong origin, cloned authenticator...
            log.info("authentication rejected: %s", exc)
            raise failure

        credential.sign_count = verified.new_sign_count
        credential.last_used_at = utcnow()
        db.commit()
        return session_response(db, user, "webauthn")

    # ------------------------------------------------------------ TOTP fallback
    def totp_for(user: User) -> pyotp.TOTP:
        secret = secrets_box.open(user.totp_secret_enc, user.id.encode()).decode()
        return pyotp.TOTP(secret)

    def check_totp(user: User, code: str) -> bool:
        """Constant-time TOTP check with ±1 step drift and replay protection."""
        totp = totp_for(user)
        current = int(time.time()) // totp.interval
        for step in (current - 1, current, current + 1):
            if step <= user.totp_last_step:
                continue  # this code (or an older one) was already used
            if hmac.compare_digest(totp.at(step * totp.interval), code):
                user.totp_last_step = step
                return True
        return False

    @app.post("/auth/totp/setup")
    def totp_setup(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
        user = db.merge(user)
        if user.totp_enabled:
            raise HTTPException(status.HTTP_409_CONFLICT, "Authenticator app already enabled")
        secret = pyotp.random_base32()
        user.totp_secret_enc = secrets_box.seal(secret.encode(), user.id.encode())
        user.totp_last_step = 0
        db.commit()
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name=settings.rp_name)
        return {"secret": secret, "otpauth_uri": uri}

    @app.post("/auth/totp/enable")
    def totp_enable(
        body: TotpCodeIn, user: User = Depends(current_user), db: Session = Depends(get_db)
    ) -> dict:
        user = db.merge(user)
        if user.totp_enabled or user.totp_secret_enc is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Start authenticator setup first")
        if not check_totp(user, body.code):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "That code is not valid")
        user.totp_enabled = True
        db.commit()
        return {"totp_enabled": True}

    @app.post("/auth/login/totp")
    def login_totp(body: TotpLoginIn, db: Session = Depends(get_db)) -> dict:
        user = db.scalar(select(User).where(User.username == body.username.strip().lower()))
        if user is None or not user.totp_enabled or not check_totp(user, body.code):
            db.rollback()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or code")
        db.commit()
        return session_response(db, user, "otp")

    # ------------------------------------------------------------ sessions
    @app.post("/auth/token/refresh")
    def refresh(body: RefreshIn, db: Session = Depends(get_db)) -> dict:
        rotated = tokens.rotate_refresh_token(db, body.refresh_token)
        if rotated is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired, sign in again")
        user_id, new_refresh = rotated
        user = db.get(User, user_id)
        return {
            "access_token": tokens.issue_access_token(user, "refresh"),
            "refresh_token": new_refresh,
            "token_type": "Bearer",  # nosec B105 - OAuth token type label, not a secret
            "expires_in": settings.access_token_ttl,
            "user": _user_out(user),
        }

    @app.post("/auth/logout")
    def logout(body: RefreshIn, db: Session = Depends(get_db)) -> dict:
        tokens.revoke_by_token(db, body.refresh_token)
        return {"status": "signed_out"}

    @app.get("/auth/me")
    def me(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
        count = len(db.scalars(select(Credential.id).where(Credential.user_id == user.id)).all())
        return _user_out(user, count)

    return app

