# SecureSign threat model (STRIDE)

## Assets

- User accounts and the sessions that prove who is signing.
- Per-user ECDSA private signing keys.
- Signature records and receipts: proof that *this exact file* was signed by *this user* at *this time*.
- The audit trail.

## Trust boundaries

1. Browser ↔ API (public internet, TLS terminated by the hosting platform: Render, or Caddy on EC2).
2. Signing service ↔ auth service: the signing service trusts only tokens it can verify with the auth service's JWKS.
3. Services ↔ PostgreSQL: each service has its own database.
4. Operators with database access. This is the reason the audit log is hash-chained and private keys are encrypted.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Where |
| --- | --- | --- | --- |
| **S**poofing | Phishing site captures a password | No passwords. A passkey is bound to the RP ID and origin, and the server checks both. | `auth/app/main.py` (`verify_*_response` with `expected_origin`, `expected_rp_id`) |
| Spoofing | Replay of a captured WebAuthn response | Random server-side challenge, single use, burned before verification, 5-minute expiry. | `take_ceremony` |
| Spoofing | Cloned authenticator | Signature counter must increase. | `credential_current_sign_count` |
| Spoofing | Forged or `alg:none` JWT | ES256 only (algorithm pinned); `iss`, `aud`, `exp` and `sub` required. | `TokenService.decode_access_token`, signing `TokenVerifier` |
| Spoofing | Stolen refresh token | Tokens rotate on every use. Reuse of an old token revokes the whole family. Tokens are stored as hashes. | `rotate_refresh_token` |
| Spoofing | TOTP brute force or replay | Rate limit, ±1 step window, the last used step is remembered, constant-time compare. | `check_totp` |
| **T**ampering | File changed after signing | SHA-256 bound inside the signed payload. Verification reports `tampered`. | `/documents/verify` |
| Tampering | Receipt edited (e.g. signer name) | ECDSA verification fails, so `invalid_receipt`. The public key is taken from the server registry, never from the receipt. | `/documents/verify` |
| Tampering | Insider edits or deletes audit rows | Hash chain: `GET /audit/verify` reports the first broken link. | `audit.py` |
| **R**epudiation | "I never signed that" | Signature made with the user's own key, after passkey authentication. Audit entry recorded with timestamp. | `sign_document` |
| **I**nformation disclosure | Database dump leaks keys or TOTP seeds | AES-256-GCM envelope encryption, with the master key supplied by environment only. Refresh tokens stored as SHA-256. Document contents never stored. | `KeyVault`, `SecretBox` |
| Information disclosure | Username enumeration | Login options are identical for unknown users; TOTP errors are generic. | `login_options`, `login_totp` |
| Information disclosure | Reading other users' receipts | Ownership check returns 404 for others' records. | `get_receipt` |
| **D**enial of service | Credential stuffing, large uploads | Per-IP sliding-window limits, body-size limits (64 KB auth, 5 MB files). | `RateLimitMiddleware`, `BodySizeLimitMiddleware` |
| **E**levation of privilege | Path traversal via file name | File name reduced to its base name and printable characters. No files are written to disk. | `_safe_filename` |
| Elevation of privilege | Cross-site requests | No cookies are used (bearer tokens only), so there is no CSRF vector. Strict CORS allow-list. | CORS middleware |

## Known limitations

- Rate limiting is in-memory per process. Running several replicas would need a shared store such as Redis.
- The key-encryption key lives in an environment variable. A production system would use a KMS or HSM (e.g. AWS KMS) so the raw key never reaches the application host.
- Receipts are not RFC 3161 time-stamped, and the platform does not issue X.509 certificates or produce PAdES-embedded PDF signatures.
- The refresh token is held in `sessionStorage`, so an XSS bug could read it. CSP and React's escaping reduce that risk.
