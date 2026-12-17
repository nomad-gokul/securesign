import base64
import json

from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import update

from app.crypto import canonical_json, verify
from app.db import AuditEntry, SigningKey

from .conftest import bearer, make_token

CONTRACT = b"%PDF-1.7\nEmployment agreement between OneSpan and Gokul.\n"


def sign(client, data=CONTRACT, filename="contract.pdf", **who):
    return client.post(
        "/documents/sign", files={"file": (filename, data, "application/pdf")}, headers=bearer(**who)
    )


def test_sign_returns_verifiable_receipt(client):
    r = sign(client)
    assert r.status_code == 200, r.text
    receipt = r.json()
    payload = receipt["payload"]
    assert receipt["algorithm"] == "ECDSA_P256_SHA256"
    assert payload["document_name"] == "contract.pdf"
    assert payload["signer_name"] == "alice"
    assert len(payload["document_sha256"]) == 64
    # The receipt can be checked offline with nothing but the public key.
    assert verify(receipt["public_key_pem"], canonical_json(payload), receipt["signature"])


def test_verify_with_receipt(client):
    receipt = sign(client).json()
    r = client.post(
        "/documents/verify",
        files={"file": ("contract.pdf", CONTRACT), "receipt": ("r.json", json.dumps(receipt))},
    )
    assert r.json()["status"] == "valid"


def test_verify_by_document_hash_lists_all_signers(client):
    sign(client, sub="user-1", name="alice")
    sign(client, sub="user-2", name="bob")
    r = client.post("/documents/verify", files={"file": ("contract.pdf", CONTRACT)})
    body = r.json()
    assert body["status"] == "valid"
    assert sorted(s["signer_name"] for s in body["signatures"]) == ["alice", "bob"]


def test_modified_document_is_detected(client):
    receipt = sign(client).json()
    altered = CONTRACT.replace(b"Gokul", b"Mallory")
    r = client.post(
        "/documents/verify",
        files={"file": ("contract.pdf", altered), "receipt": ("r.json", json.dumps(receipt))},
    )
    assert r.json()["status"] == "tampered"
    r = client.post("/documents/verify", files={"file": ("contract.pdf", altered)})
    assert r.json()["status"] == "not_found"


def test_forged_receipt_is_rejected(client):
    receipt = sign(client).json()
    receipt["payload"]["signer_name"] = "ceo"  # edit the signed payload
    r = client.post(
        "/documents/verify",
        files={"file": ("contract.pdf", CONTRACT), "receipt": ("r.json", json.dumps(receipt))},
    )
    assert r.json()["status"] == "invalid_receipt"


def test_receipt_signed_by_attacker_key_is_rejected(client):
    receipt = sign(client).json()
    from cryptography.hazmat.primitives import hashes, serialization

    attacker = ec.generate_private_key(ec.SECP256R1())
    receipt["signature"] = base64.b64encode(
        attacker.sign(canonical_json(receipt["payload"]), ec.ECDSA(hashes.SHA256()))
    ).decode()
    receipt["public_key_pem"] = attacker.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    r = client.post(
        "/documents/verify",
        files={"file": ("contract.pdf", CONTRACT), "receipt": ("r.json", json.dumps(receipt))},
    )
    assert r.json()["status"] == "invalid_receipt"


def test_garbage_receipt_is_a_400(client):
    r = client.post(
        "/documents/verify", files={"file": ("c.pdf", CONTRACT), "receipt": ("r.json", b"not json")}
    )
    assert r.status_code == 400


def test_signing_requires_valid_token(client):
    assert client.post("/documents/sign", files={"file": ("a.txt", b"x")}).status_code == 401
    expired = {"Authorization": f"Bearer {make_token(exp=1)}"}
    assert client.post("/documents/sign", files={"file": ("a.txt", b"x")}, headers=expired).status_code == 401
    wrong_aud = {"Authorization": f"Bearer {make_token(aud='other-app')}"}
    assert client.post("/documents/sign", files={"file": ("a.txt", b"x")}, headers=wrong_aud).status_code == 401
    rogue = ec.generate_private_key(ec.SECP256R1())
    forged = {"Authorization": f"Bearer {make_token(key=rogue)}"}
    assert client.post("/documents/sign", files={"file": ("a.txt", b"x")}, headers=forged).status_code == 401


def test_empty_and_oversized_files_are_rejected(client):
    assert sign(client, data=b"").status_code == 400
    assert sign(client, data=b"A" * (1024 * 1024 + 1)).status_code == 413


def test_path_traversal_filename_is_sanitised(client):
    receipt = sign(client, filename="../../etc/passwd").json()
    assert receipt["payload"]["document_name"] == "passwd"


def test_users_only_see_their_own_documents_and_receipts(client):
    receipt = sign(client, sub="user-1", name="alice").json()
    sig_id = receipt["payload"]["signature_id"]
    assert len(client.get("/documents", headers=bearer(sub="user-1", name="alice")).json()["documents"]) == 1
    assert client.get("/documents", headers=bearer(sub="user-2", name="bob")).json()["documents"] == []
    assert client.get(f"/documents/{sig_id}/receipt", headers=bearer(sub="user-2", name="bob")).status_code == 404
    assert client.get(f"/documents/{sig_id}/receipt", headers=bearer(sub="user-1", name="alice")).status_code == 200


def test_private_keys_are_wrapped_at_rest(client):
    sign(client)
    factory = client.app.state.session_factory
    with factory() as db:
        key = db.query(SigningKey).one()
    assert b"PRIVATE KEY" not in key.private_key_enc
    assert key.public_key_pem.startswith("-----BEGIN PUBLIC KEY-----")


def test_audit_chain_is_valid_and_detects_tampering(client):
    sign(client)
    client.post("/documents/verify", files={"file": ("c.pdf", CONTRACT)})
    entries = client.get("/audit", headers=bearer()).json()["entries"]
    assert {e["action"] for e in entries} >= {"key.created", "document.signed"}
    chain = client.get("/audit/verify").json()
    assert chain["valid"] is True and chain["entries"] == 3

    # An insider edits history directly in the database...
    factory = client.app.state.session_factory
    with factory() as db:
        db.execute(update(AuditEntry).where(AuditEntry.seq == 2).values(details='{"name":"innocent.pdf"}'))
        db.commit()
    chain = client.get("/audit/verify").json()
    assert chain == {"valid": False, "entries": 2, "broken_at_seq": 2}


def test_deleting_an_audit_entry_breaks_the_chain(client):
    sign(client)
    sign(client, data=b"second document")
    factory = client.app.state.session_factory
    with factory() as db:
        db.query(AuditEntry).filter(AuditEntry.seq == 2).delete()
        db.commit()
    assert client.get("/audit/verify").json()["valid"] is False


def test_public_key_endpoint(client):
    receipt = sign(client).json()
    r = client.get(f"/keys/{receipt['payload']['key_id']}")
    assert r.status_code == 200
    assert r.json()["public_key_pem"] == receipt["public_key_pem"]
    assert client.get("/keys/does-not-exist").status_code == 404
