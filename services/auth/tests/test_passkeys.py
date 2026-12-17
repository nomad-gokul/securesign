from .conftest import ORIGIN, login, register
from .softauthn import SoftAuthenticator


def test_register_and_sign_in_with_passkey(client, authenticator):
    r = register(client, authenticator)
    assert r.status_code == 200, r.text
    session = r.json()
    assert session["user"]["username"] == "alice"
    assert session["token_type"] == "Bearer"

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {session['access_token']}"})
    assert me.status_code == 200
    assert me.json()["passkeys"] == 1

    r = login(client, authenticator, username="alice")
    assert r.status_code == 200, r.text
    assert r.json()["user"]["username"] == "alice"


def test_usernameless_sign_in_with_discoverable_passkey(client, authenticator):
    assert register(client, authenticator).status_code == 200
    r = client.post("/auth/login/options", json={})
    assert "allowCredentials" not in r.json()["options"] or not r.json()["options"]["allowCredentials"]
    assertion = authenticator.get(r.json()["options"])
    r = client.post(
        "/auth/login/verify", json={"ceremony_id": r.json()["ceremony_id"], "credential": assertion}
    )
    assert r.status_code == 200


def test_duplicate_username_is_rejected(client, authenticator):
    assert register(client, authenticator).status_code == 200
    r = client.post("/auth/register/options", json={"username": "ALICE"})
    assert r.status_code == 409


def test_invalid_username_is_rejected(client):
    r = client.post("/auth/register/options", json={"username": "a b<script>"})
    assert r.status_code == 422


def test_registration_from_wrong_origin_is_rejected(client, authenticator):
    r = client.post("/auth/register/options", json={"username": "mallory"})
    body = r.json()
    credential = authenticator.create(body["options"], origin="https://evil.example")
    r = client.post("/auth/register/verify", json={"ceremony_id": body["ceremony_id"], "credential": credential})
    assert r.status_code == 400


def test_registration_for_wrong_rp_id_is_rejected(client, authenticator):
    r = client.post("/auth/register/options", json={"username": "mallory"})
    body = r.json()
    credential = authenticator.create(body["options"], rp_id="evil.example")
    r = client.post("/auth/register/verify", json={"ceremony_id": body["ceremony_id"], "credential": credential})
    assert r.status_code == 400


def test_phishing_origin_cannot_sign_in(client, authenticator):
    assert register(client, authenticator).status_code == 200
    r = login(client, authenticator, origin="https://login-securesign.evil.example")
    assert r.status_code == 401


def test_challenge_cannot_be_replayed(client, authenticator):
    assert register(client, authenticator).status_code == 200
    r = client.post("/auth/login/options", json={"username": "alice"})
    body = r.json()
    assertion = authenticator.get(body["options"])
    payload = {"ceremony_id": body["ceremony_id"], "credential": assertion}
    assert client.post("/auth/login/verify", json=payload).status_code == 200
    assert client.post("/auth/login/verify", json=payload).status_code == 400


def test_cloned_authenticator_is_detected_by_sign_count(client, authenticator):
    assert register(client, authenticator).status_code == 200
    assert login(client, authenticator, counter=5).status_code == 200
    # A cloned key replays an older counter value: must be refused.
    assert login(client, authenticator, counter=3).status_code == 401


def test_forged_signature_is_rejected(client, authenticator):
    assert register(client, authenticator).status_code == 200
    impostor = SoftAuthenticator("localhost", ORIGIN)
    impostor.credential_id = authenticator.credential_id  # same id, different private key
    impostor.user_handle = authenticator.user_handle
    assert login(client, impostor).status_code == 401


def test_unknown_credential_is_rejected(client, authenticator):
    assert register(client, authenticator).status_code == 200
    stranger = SoftAuthenticator("localhost", ORIGIN)
    assert login(client, stranger).status_code == 401


def test_unknown_username_does_not_leak_existence(client, authenticator):
    assert register(client, authenticator).status_code == 200
    r = client.post("/auth/login/options", json={"username": "nobody-here"})
    assert r.status_code == 200
    assert not r.json()["options"].get("allowCredentials")


def test_passkey_of_other_user_cannot_complete_their_ceremony(client, authenticator):
    assert register(client, authenticator, username="alice").status_code == 200
    bob_key = SoftAuthenticator("localhost", ORIGIN)
    assert register(client, bob_key, username="bob").status_code == 200
    # Ceremony started for alice, completed with bob's passkey.
    r = login(client, bob_key, username="alice")
    assert r.status_code == 401
