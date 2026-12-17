import os
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

ISSUER_KEY = ec.generate_private_key(ec.SECP256R1())
ISSUER_PUBLIC_PEM = ISSUER_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode()


def make_token(sub="user-1", name="alice", key=ISSUER_KEY, **overrides):
    now = int(time.time())
    claims = {"iss": "securesign-auth", "aud": "securesign", "sub": sub, "name": name, "iat": now, "exp": now + 600}
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="ES256")


def bearer(**kwargs):
    return {"Authorization": f"Bearer {make_token(**kwargs)}"}


@pytest.fixture
def settings(tmp_path):
    return Settings(
        database_url=os.getenv("TEST_DATABASE_URL") or f"sqlite:///{tmp_path}/signing.db",
        auth_public_key_pem=ISSUER_PUBLIC_PEM,
        max_upload_bytes=1024 * 1024,
        rate_limit_per_minute=10_000,
    )


@pytest.fixture
def client(settings):
    if settings.database_url.startswith("postgresql"):
        from sqlalchemy import create_engine

        from app.db import Base

        engine = create_engine(settings.database_url)
        Base.metadata.drop_all(engine)
        engine.dispose()
    with TestClient(create_app(settings)) as c:
        yield c
