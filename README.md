# SecureSign

**Passwordless passkey sign-in and tamper-evident digital signatures.**

[![CI](https://github.com/nomad-gokul/securesign/actions/workflows/ci.yml/badge.svg)](https://github.com/nomad-gokul/securesign/actions/workflows/ci.yml)

**Live demo:** https://nomad-gokul.github.io/securesign/

SecureSign is a small digital-agreement platform with two Python microservices and a TypeScript client:

- **Auth service.** Registers and signs users in with **passkeys (WebAuthn / FIDO2)**. It issues short-lived **ES256 JWTs** with rotating refresh tokens and offers a **TOTP** authenticator-app fallback.
- **Signing service.** Hashes uploaded documents with **SHA-256**, signs them with a per-user **ECDSA P-256** key, verifies signatures, and records every action in a **hash-chained, tamper-evident audit log**.
- **Web client.** React + TypeScript (Vite) on GitHub Pages. It can also verify a signature receipt entirely in the browser with the Web Crypto API.

## Architecture

```mermaid
flowchart LR
    B["Browser<br/>React + TypeScript<br/>(GitHub Pages)"] -- "WebAuthn ceremony<br/>JSON over HTTPS" --> A["Auth service<br/>FastAPI · Docker"]
    B -- "Bearer JWT<br/>multipart upload" --> S["Signing service<br/>FastAPI · Docker"]
    S -- "fetch JWKS<br/>(verify ES256 tokens)" --> A
    A --> DA[("PostgreSQL<br/>auth db")]
    S --> DS[("PostgreSQL<br/>signing db")]
```

The services share no code and no database. The signing service never sees a credential: it trusts only tokens it can verify against the auth service's published public key (`/.well-known/jwks.json`).

### Signing flow

1. The user signs in with a passkey. The auth service verifies the WebAuthn assertion and issues a 10-minute ES256 access token.
2. The client uploads a file to `POST /documents/sign` with that token.
3. The signing service computes `SHA-256(file)` and builds a canonical JSON payload: hash, file name, size, signer, key id and timestamp. It signs that payload with the user's ECDSA P-256 key.
4. The user downloads the **receipt**: payload + signature + public key. If any byte of the file changes, the hash no longer matches and verification reports `tampered`. If the payload is edited, the signature fails and verification reports `invalid_receipt`.

## Security design

| Area | What is implemented |
| --- | --- |
| Phishing-resistant login | WebAuthn with origin and RP ID checks. A passkey created for this site cannot be used on a look-alike domain. Discoverable credentials allow sign-in without a username. |
| Replay protection | Challenges are random, stored server-side, single-use (burned before verification) and expire after 5 minutes. |
| Cloned authenticators | The signature counter is enforced: an assertion with a counter that didn't increase is rejected. |
| Sessions | ES256 access tokens (algorithm pinned, `iss`/`aud`/`exp` required). Opaque refresh tokens stored only as SHA-256 hashes, rotated on every use. **Reuse detection** revokes the whole token family. |
| Account recovery | TOTP (RFC 6238) with ±1 step drift, constant-time comparison and replay protection. The seed is encrypted at rest with AES-256-GCM. |
| Key management | Each user's ECDSA private key is wrapped with AES-256-GCM under a master key (envelope encryption), with the key id bound as associated data. |
| Integrity | Hash-chained audit log: each entry commits to the previous entry's hash, so edits, deletions and re-ordering are detected by `GET /audit/verify`. Writes are serialised with a Postgres advisory lock. |
| Abuse and input | Per-IP sliding-window rate limits on auth and document endpoints, request size limits, file-name sanitisation, strict CORS allow-list, no cookies (so no CSRF surface), and generic errors that don't reveal whether a username exists. |
| HTTP hardening | `nosniff`, `X-Frame-Options: DENY`, restrictive CSP, HSTS, `no-store`, `no-referrer`. API docs are disabled in production. |
| Secure SDLC | STRIDE [threat model](docs/threat-model.md). Bandit SAST and pytest suites on SQLite **and** PostgreSQL in CI. A browser end-to-end test drives real Chrome with a virtual FIDO2 authenticator. |

## API

| Service | Method and path | Purpose |
| --- | --- | --- |
| auth | `POST /auth/register/options` → `POST /auth/register/verify` | Create an account with a passkey |
| auth | `POST /auth/login/options` → `POST /auth/login/verify` | Sign in with a passkey |
| auth | `POST /auth/totp/setup`, `POST /auth/totp/enable`, `POST /auth/login/totp` | Authenticator-app fallback |
| auth | `POST /auth/token/refresh`, `POST /auth/logout`, `GET /auth/me` | Session management |
| auth | `GET /.well-known/jwks.json` | Public key for token verification |
| signing | `POST /documents/sign` | Sign a file (auth required) |
| signing | `POST /documents/verify` | Verify a file, with or without a receipt (public) |
| signing | `GET /documents`, `GET /documents/{id}/receipt` | Your signatures |
| signing | `GET /audit`, `GET /audit/verify` | Your audit entries; verify the whole chain |
| signing | `GET /keys/{key_id}` | Public key of a signer |

Interactive OpenAPI docs are served at `/auth/docs` and `/docs` when not running in production.

## Run locally

Requirements: Python 3.13, Node 22. PostgreSQL is optional, because SQLite is used by default.

```bash
# auth service on :8000
cd services/auth && pip install -r requirements-dev.txt
uvicorn app.main:create_app --factory --port 8000

# signing service on :8001
cd services/signing && pip install -r requirements-dev.txt
AUTH_JWKS_URL=http://localhost:8000/.well-known/jwks.json uvicorn app.main:create_app --factory --port 8001

# web client on :5173
cd frontend && npm install
VITE_AUTH_API_URL=http://localhost:8000 VITE_SIGNING_API_URL=http://localhost:8001 npm run dev
```

Or start Postgres and both services with Docker: `docker compose up --build`.

Passkeys work on `http://localhost` without HTTPS. Anywhere else they need HTTPS.

## Tests

```bash
cd services/auth && pytest -q        # 23 tests
cd services/signing && pytest -q     # 15 tests
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost/db pytest -q   # same suites on Postgres
bandit -r services/auth/app services/signing/app
python e2e/browser_e2e.py http://localhost:5173/   # full flow in Chrome with a virtual authenticator
```

The auth tests use a small software FIDO2 authenticator (`services/auth/tests/softauthn.py`) that produces real attestation objects and ES256 assertions. So the tests exercise genuine WebAuthn verification, including wrong-origin, wrong-RP, forged-signature, replay and cloned-key cases.

## Deployment

- **Frontend:** GitHub Pages, deployed by `.github/workflows/pages.yml`. The API URLs come from the repository variables `AUTH_API_URL` and `SIGNING_API_URL`.
- **API (live demo):** both services run as Docker web services on **Render**, defined in the [`render.yaml`](render.yaml) Blueprint. Each has its own **Neon** serverless PostgreSQL database. Render generates the secrets (JWT key seed, encryption keys) at first deploy. The free tier sleeps when idle, so the first request after a pause takes up to a minute while the client shows a "waking up" notice.
- **Alternative:** a single AWS EC2 instance running Docker Compose with Caddy for automatic HTTPS. See [`deploy/aws`](deploy/aws/README.md).

## Repository layout

```
services/auth/      FastAPI auth service (WebAuthn, JWT, TOTP) + tests
services/signing/   FastAPI signing service (ECDSA, receipts, audit chain) + tests
frontend/           React + TypeScript client (Vite)
e2e/                Browser end-to-end test (Playwright + Chrome virtual authenticator)
deploy/             Docker Compose, Caddy and EC2 setup script (alternative to render.yaml)
docs/               Threat model
```

## License

MIT © Gokul Kumar
