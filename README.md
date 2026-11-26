# CertiChat

**CertiChat** is a WhatsApp-inspired web messaging application that demonstrates RSA, JWT and X.509 digital certificates integrated into a practical secure communication system. Built as a semester cybersecurity project.

---

## Features

| Feature | Status |
|---|---|
| User registration & login (Argon2 password hashing) | ✅ |
| JWT RS256 access tokens | ✅ |
| RSA-2048 key pair generation (browser Web Crypto API) | ✅ |
| X.509 certificate issuance from a private CA | ✅ |
| SPKI + proof-of-possession certificate requests | ✅ |
| Certificate validation, expiry & revocation | ✅ |
| AES-256-GCM message encryption | ✅ |
| RSA-OAEP per-message key wrapping | ✅ |
| RSA-PSS digital signatures on message envelopes | ✅ |
| Real-time delivery via Flask-SocketIO | ✅ |
| Security audit log (no plaintext messages stored) | ✅ |
| Admin dashboard (users, certificates, audit log) | ✅ |
| WhatsApp-inspired UI with certificate trust indicators | ✅ |

---

## Message verification flow

Each message is encrypted in the browser with a fresh AES-256-GCM key,
the key is wrapped to the recipient's certified RSA-OAEP key, and the
sender signs the message envelope (including its timestamp and signing
certificate ID). The recipient validates the sender's issued
signing certificate and signature before attempting decryption; a failed
check is displayed as rejected and its plaintext is never shown.

Certificate requests use a short-lived, key-bound proof-of-possession
challenge. Encryption keys prove possession by decrypting a CA-generated
challenge, while signing keys sign their challenge with RSA-PSS. A
traditional PKCS#10 CSR is also accepted by the API.

---

## Architecture

```
Browser A                        Flask Server                  Browser B
┌──────────────┐    encrypted    ┌─────────────────┐    encrypted    ┌──────────────┐
│ RSA keys     │◄───packages────►│ Route, Store    │◄───packages────►│ RSA keys     │
│ AES encrypt  │                 │ JWT validation  │                 │ AES decrypt  │
│ RSA-PSS sign │                 │ CA (Python      │                 │ RSA-PSS vrfy │
│ Cert verify  │                 │  cryptography)  │                 │ Cert verify  │
└──────────────┘                 └────────┬────────┘                 └──────────────┘
                                          │
                                     SQLite DB
                              (ciphertext, metadata only)
```

**Trust boundary:** The Flask server never sees plaintext messages or user private keys.

---

## Quick Start

### 1. Prerequisites

- Python 3.11+
- Node.js 20.19+ (for the Vite frontend build)
- A virtual environment (recommended)

### 2. Setup

```powershell
# Clone / enter the project
cd Certichat-simple-whatsapp-clone

# Create and activate virtual environment
py -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Install and build the React frontend
cd frontend
npm ci
npm run build
cd ..

# Copy the example env file
copy .env.example .env
# Edit .env to set SECRET_KEY to a random string
```

### 3. Run

```powershell
python run.py
```

On first run `run.py` automatically:
- Generates a **JWT RS256 signing key pair** (`ca_private/jwt_*.pem`)
- Generates a **CA RSA-4096 key pair** and a **self-signed Root CA X.509 certificate** (`ca_private/ca_*.pem`)
- Creates the SQLite database schema

Then opens at **http://127.0.0.1:5000**

The UI is a React SPA built with Vite. Its production bundle is served by
Flask at `/`, `/login`, `/register`, `/chat`, and `/admin/`; the REST and
Socket.IO services remain in the Flask backend. Rebuild the frontend after
changing files under `frontend/`.

For frontend development, leave Flask running on port 5000 and run
`npm run dev` from `frontend/`. Open the Vite URL (normally
`http://127.0.0.1:5173`); API, static helper, and Socket.IO requests are
proxied to Flask.

### 4. Test

```powershell
pytest tests/ -v
```

---

## Usage walkthrough

1. **Register** two accounts in two separate browser windows/profiles.
2. Open the **🔐 key manager** and generate RSA key pairs for each user.
3. Click **Request Encryption Certificate** and **Request Signing Certificate** for both users.
4. Start a conversation — the UI shows the peer's certificate trust status.
5. Send a message; it is encrypted client-side before reaching the server.
6. The database stores ciphertext only — verify with an SQLite browser.
7. The receiving user decrypts and verifies the signature automatically.
8. Admin users can visit `/admin/` to view certificates and revoke them.

---

## Deployment

Read [deploy.md](./deploy.md) before deploying. It contains the current build
and startup commands, required secrets, persistent storage requirements,
security blockers, verification steps, and backup guidance. No deployment has
been performed.

---

## Security notes & limitations

> This is an **educational prototype** — not a production messenger.

- RSA key-wrapping does **not provide forward secrecy** (document as a known limitation).
- The server can observe communication **metadata** (sender, recipient, timestamp, size).
- Browser private key storage uses `localStorage` protected by PBKDF2+AES-GCM; this has known limitations.
- The application does **not** implement the Signal Protocol.
- CA identity verification relies on matching the JWT-authenticated username — not out-of-band identity proofing.

---

## Project structure

```
certichat/
├── run.py                   # Entry point & bootstrap
├── frontend/                # React + Vite single-page application
│   ├── src/                 # React screens and API client
│   └── package.json         # Frontend dependencies and build scripts
├── app/
│   ├── __init__.py          # Application factory
│   ├── config.py            # Configuration
│   ├── auth/                # Registration, login, JWT
│   ├── users/               # User search & profiles
│   ├── pki/                 # CA, CSR, validation, revocation
│   ├── messaging/           # Conversations, messages, Socket.IO
│   ├── admin/               # Admin dashboard
│   ├── pages/               # Routes serving the React SPA bundle
│   ├── models/              # SQLAlchemy models
│   └── static/
│       ├── dist/            # Vite production output (served by Flask)
│       ├── css/style.css
│       └── js/
│           ├── crypto.js        # Web Crypto API helpers
│           ├── certificates.js  # Certificate management
│           └── socket.io.min.js # Socket.IO browser client
├── ca_private/              # CA & JWT keys (NEVER commit)
├── instance/                # SQLite database
├── tests/                   # Pytest test suite
└── requirements.txt
```

---

## Cryptographic algorithms

| Purpose | Algorithm |
|---|---|
| User encryption key pair | RSA-2048 / RSA-OAEP / SHA-256 |
| User signing key pair | RSA-2048 / RSA-PSS / SHA-256 |
| Message encryption | AES-256-GCM |
| AES key wrapping | RSA-OAEP / SHA-256 / MGF1-SHA-256 |
| Message signing | RSA-PSS / SHA-256 / saltLength=32 |
| CA root certificate | RSA-4096 / SHA-256 |
| JWT signing | RS256 (RSA-2048) |
| Password hashing | Argon2id |
| Key export protection | PBKDF2-SHA-256 (250k iters) + AES-256-GCM |

---

## API reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | — | Register user |
| POST | `/api/auth/login` | — | Login, get JWT |
| GET | `/api/auth/me` | JWT | Current user info |
| GET | `/api/users` | JWT | Search users |
| GET | `/api/users/<id>` | JWT | Get user profile |
| GET | `/api/pki/ca-cert` | — | Download CA certificate |
| POST | `/api/pki/csr/challenge` | JWT | Create a key-bound proof-of-possession challenge |
| POST | `/api/pki/csr` | JWT | Submit certificate request |
| GET | `/api/pki/certificates/<user_id>` | JWT | Get user's certificates |
| GET | `/api/pki/certificates/<id>/status` | — | Check certificate status |
| POST | `/api/pki/certificates/<id>/revoke` | JWT + Admin | Revoke certificate |
| POST | `/api/pki/validate` | JWT | Validate a certificate PEM |
| GET | `/api/pki/crl` | — | Download Certificate Revocation List |
| POST | `/api/conversations` | JWT | Create/get conversation |
| GET | `/api/conversations` | JWT | List conversations |
| GET | `/api/conversations/<id>/messages` | JWT | Fetch encrypted messages |
| POST | `/api/conversations/<id>/messages` | JWT | Send encrypted message |
