import time

import jwt
import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select

from app.db import User
from app.main import create_app

from .conftest import make_settings, register


def auth_header(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


def test_access_token_is_es256_with_expected_claims(client, authenticator):
    session = register(client, authenticator).json()
    header = jwt.get_unverified_header(session["access_token"])
    assert header["alg"] == "ES256"
    jwks = client.get("/.well-known/jwks.json").json()
    assert jwks["keys"][0]["kid"] == header["kid"]
    key = jwt.PyJWK(jwks["keys"][0]).key
    claims = jwt.decode(session["access_token"], key, algorithms=["ES256"], audience="securesign")
    assert claims["name"] == "alice"
    assert claims["amr"] == ["webauthn"]
    assert claims["exp"] - claims["iat"] == 600


def test_tampered_and_unsigned_tokens_are_rejected(client, authenticator):
    session = register(client, authenticator).json()
    token = session["access_token"]
    head, payload, sig = token.split(".")
    tampered = f"{head}.{payload[:-2]}AA.{sig}"
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401

    claims = jwt.decode(token, options={"verify_signature": False})
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {unsigned}"}).status_code == 401

    forged_hs = jwt.encode(claims, "guessed-secret-guessed-secret-123", algorithm="HS256")
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {forged_hs}"}).status_code == 401
    assert client.get("/auth/me").status_code == 401


def test_refresh_rotation_and_reuse_detection(client, authenticator):
    session = register(client, authenticator).json()
    first = session["refresh_token"]

    r = client.post("/auth/token/refresh", json={"refresh_token": first})
    assert r.status_code == 200
    second = r.json()["refresh_token"]
    assert second != first

    # Presenting the old token again looks like theft: the whole family dies.
    assert client.post("/auth/token/refresh", json={"refresh_token": first}).status_code == 401
    assert client.post("/auth/token/refresh", json={"refresh_token": second}).status_code == 401


def test_logout_revokes_refresh_token(client, authenticator):
    session = register(client, authenticator).json()
    assert client.post("/auth/logout", json={"refresh_token": session["refresh_token"]}).status_code == 200
    r = client.post("/auth/token/refresh", json={"refresh_token": session["refresh_token"]})
    assert r.status_code == 401


def test_totp_setup_enable_and_fallback_login(client, authenticator):
    session = register(client, authenticator).json()
    r = client.post("/auth/totp/setup", headers=auth_header(session))
    assert r.status_code == 200
    secret = r.json()["secret"]
    assert r.json()["otpauth_uri"].startswith("otpauth://totp/")

    totp = pyotp.TOTP(secret)
    assert client.post("/auth/totp/enable", json={"code": "000000"}, headers=auth_header(session)).status_code in (400,)
    r = client.post("/auth/totp/enable", json={"code": totp.now()}, headers=auth_header(session))
    assert r.status_code == 200

    # Same code cannot be used twice (replay protection).
    assert client.post("/auth/login/totp", json={"username": "alice", "code": totp.now()}).status_code == 401

    next_code = totp.at(time.time() + totp.interval)
    r = client.post("/auth/login/totp", json={"username": "alice", "code": next_code})
    assert r.status_code == 200
    claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert claims["amr"] == ["otp"]


def test_totp_login_fails_generically(client, authenticator):
    register(client, authenticator)
    r1 = client.post("/auth/login/totp", json={"username": "alice", "code": "123456"})
    r2 = client.post("/auth/login/totp", json={"username": "ghost", "code": "123456"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()


def test_totp_secret_is_encrypted_at_rest(client, authenticator):
    session = register(client, authenticator).json()
    secret = client.post("/auth/totp/setup", headers=auth_header(session)).json()["secret"]

    # Read the raw column straight from the database.
    engine = create_engine(client.app.state.settings.database_url)
    with engine.connect() as conn:
        stored = conn.execute(select(User.totp_secret_enc)).scalar_one()
    engine.dispose()
    assert secret.encode() not in stored
    assert len(stored) > len(secret)


def test_rate_limit_on_auth_endpoints(tmp_path):
    app = create_app(make_settings(tmp_path, rate_limit_per_minute=5))
    with TestClient(app) as c:
        codes = [c.post("/auth/login/options", json={}).status_code for _ in range(7)]
    assert codes[:5] == [200] * 5
    assert codes[5:] == [429, 429]


def test_security_headers_and_cors(client):
    r = client.get("/auth/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    allowed = client.options(
        "/auth/login/options",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"},
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
    blocked = client.options(
        "/auth/login/options",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert blocked.headers.get("access-control-allow-origin") is None


def test_oversized_body_is_rejected(client):
    big = {"ceremony_id": "x", "credential": {"blob": "A" * 100_000}}
    assert client.post("/auth/register/verify", json=big).status_code == 413


def test_jwt_key_can_be_derived_from_a_generated_seed(tmp_path):
    import base64
    import os

    seed = base64.b64encode(os.urandom(32)).decode()
    a = make_settings(tmp_path, jwt_key_seed=seed).load_signing_key()
    b = make_settings(tmp_path, jwt_key_seed=seed).load_signing_key()
    other = make_settings(tmp_path, jwt_key_seed=base64.b64encode(os.urandom(32)).decode()).load_signing_key()
    assert a.private_numbers().private_value == b.private_numbers().private_value  # stable across restarts
    assert a.private_numbers().private_value != other.private_numbers().private_value
    assert a.curve.name == "secp256r1"
