import os

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

from .softauthn import SoftAuthenticator

RP_ID = "localhost"
ORIGIN = "http://localhost:5173"


def make_settings(tmp_path, **overrides) -> Settings:
    db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{tmp_path}/auth.db"
    values = dict(
        database_url=db_url,
        rp_id=RP_ID,
        expected_origins=[ORIGIN],
        cors_origins=[ORIGIN],
        rate_limit_per_minute=10_000,
    )
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def client(tmp_path):
    settings = make_settings(tmp_path)
    if settings.database_url.startswith("postgresql"):
        from sqlalchemy import create_engine

        from app.db import Base

        engine = create_engine(settings.database_url)
        Base.metadata.drop_all(engine)
        engine.dispose()
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def authenticator():
    return SoftAuthenticator(RP_ID, ORIGIN)


def register(client, authenticator, username="alice", display_name="Alice"):
    r = client.post("/auth/register/options", json={"username": username, "display_name": display_name})
    assert r.status_code == 200, r.text
    body = r.json()
    credential = authenticator.create(body["options"])
    r = client.post(
        "/auth/register/verify", json={"ceremony_id": body["ceremony_id"], "credential": credential}
    )
    return r


def login(client, authenticator, username=None, **kwargs):
    payload = {"username": username} if username else {}
    r = client.post("/auth/login/options", json=payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assertion = authenticator.get(body["options"], **kwargs)
    return client.post(
        "/auth/login/verify", json={"ceremony_id": body["ceremony_id"], "credential": assertion}
    )
