# CertiChat Security Review

## Application Flows

1. Registration and login create Argon2 password hashes and issue an RS256 JWT.
2. Browser key generation creates RSA-OAEP and RSA-PSS key pairs.
3. Browser proof-of-possession and CSR flows issue encryption/signing certificates.
4. Conversations are created for authenticated members.
5. Messages use AES-256-GCM with RSA-OAEP key wrapping and RSA-PSS signatures.
6. REST and Socket.IO deliver messages only inside authorized conversation membership.
7. Admin operations rely on JWT claims and verify disabled accounts through the JWT manager.
8. Docker Compose/Gunicorn serve the app behind an HTTPS reverse proxy.

## Findings and Remediation

| # | Severity | Area | Finding | Status |
|---|----------|------|---------|--------|
| 1 | HIGH | Secret configuration | The app used a predictable fallback Flask secret when `.env` was missing. | Fixed: startup now requires a non-empty production secret. |
| 2 | HIGH | Browser token storage | JWTs and session metadata were persisted in `localStorage`, exposing them to XSS. | Fixed: session data and JWTs now use `sessionStorage` only. |
| 3 | HIGH | Message integrity | The server did not verify RSA-PSS signatures or reject stale envelopes. | Fixed: server now verifies canonical envelopes and a five-minute timestamp window. |
| 4 | HIGH | Socket CORS | Socket.IO accepted all origins. | Fixed: origins are configurable through `CORS_ORIGINS`; no wildcard default remains. |
| 5 | MEDIUM | Development server | The development entrypoint enabled debug mode and unsafe Werkzeug mode. | Fixed: debug and unsafe mode require explicit opt-in; the bind address is localhost. |
| 6 | MEDIUM | Private-key permissions | CA/JWT private keys were stored without enforced restrictive permissions. | Fixed: key directories and private key files are set to owner-only permissions where supported. |
| 7 | MEDIUM | Authentication abuse | Login and registration had no throttling. | Fixed: lightweight per-account/IP in-memory throttles now return HTTP 429. |
| 8 | MEDIUM | Browser/database at-rest data | Private-key blobs and SQLite data lacked stronger application-level encryption. | Partially fixed: private key blobs remain passphrase-encrypted in the browser; SQLite and server private-key files now receive restrictive filesystem permissions. |

## Remaining Operational Requirements

- Configure `SECRET_KEY` and `CORS_ORIGINS` in the deployment environment.
- Terminate HTTPS at a reverse proxy and set `CORS_ORIGINS` to the exact public origin.
- Back up the database and `ca_private/` together.
- Protect Docker volumes and host backup files with OS-level encryption and access controls.
- Replace the in-memory throttles with Redis or another shared limiter for horizontally scaled deployments.
- Add MFA and stronger account lockout policy before high-risk public deployment.
- Scan dependencies and Docker images regularly and patch pinned packages.

## Verification

The auth and messaging suites pass:

- `tests/test_auth.py`: 8 passed
- `tests/test_messaging.py`: 6 passed
