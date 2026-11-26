# CertiChat Deployment Guide

This guide covers what must be prepared and verified before deploying CertiChat.
It is a deployment checklist, not a deployment record: **no server is configured
or deployed by following this document automatically.**

CertiChat is an educational prototype, not a production-hardened messenger.
Review the security limitations and go-live blockers below before exposing it
to the public internet.

## 1. Deployment architecture

- **Frontend:** React 18 single-page app, built by Vite from `frontend/`.
- **Backend:** Flask REST API and Flask-SocketIO, run through Gunicorn and
  `wsgi:app`.
- **Database:** SQLite by default. The database is created/migrated at startup.
- **PKI:** The app generates a private CA key/certificate and JWT RS256 keypair
  if they are missing.
- **Static app:** The Vite build is written to `app/static/dist/` and served by
  Flask. The Dockerfile builds it in a Node stage; for non-Docker deployments,
  the build must be included in the platform's build command.
- **WebSockets:** Socket.IO is required for live message delivery. The current
  Gunicorn configuration uses one worker; do not increase worker count without
  configuring a shared Socket.IO message queue and validating sticky/session
  behavior.

For the planned Oracle Cloud Always Free VM route, deploy the Docker Compose
stack on a Linux VM and put an HTTPS reverse proxy (for example, Caddy or
Nginx) in front of it. A VM is not included in this repository. Always Free
capacity depends on region and account quota.

## 2. Go-live blockers and security review

Resolve these before a public or sensitive-data deployment:

1. **This is not production-hardened.** The app has not had an independent
   security assessment. Treat it as a demo until one is completed.
2. **CA private key protection:** the bootstrap code writes the CA private key
   without a passphrase. Anyone who obtains it can issue certificates trusted
   by this app. Restrict access to the key volume, encrypt backups, and design
   key protection/rotation before handling real users.
3. **Admin bootstrap:** there is no supported first-admin provisioning flow.
   Do not expose admin routes until a deliberate, documented administrator
   provisioning process is in place. Do not make a public registration path
   grant admin access.
4. **Socket.IO CORS:** the application currently configures
   `cors_allowed_origins="*"`. Before production, restrict this to the actual
   HTTPS origin(s) and verify WebSocket upgrades through the reverse proxy.
5. **SQLite / single instance:** SQLite is suitable only for a small,
   single-instance demonstration with persistent disk storage. Do not run
   multiple app replicas against the same SQLite file. Plan a supported
   database migration and Socket.IO message queue before horizontal scaling.
6. **Browser key storage:** private keys are encrypted with a user passphrase
   before storage, but the encrypted key blob lives in browser `localStorage`.
   XSS or a compromised device/browser remains a risk. RSA key wrapping also
   does not provide forward secrecy.
7. **No built-in health/monitoring setup:** configure external availability,
   error, and resource monitoring. There is no dedicated health-check endpoint;
   use the verification steps below and add an operational health check
   separately if the platform requires one.
8. **Run the production entrypoint:** do not run `python run.py` in production;
   it enables Flask debug mode. Use the supplied Gunicorn `wsgi:app` entrypoint.
9. **HTTPS is required:** Web Crypto needs a secure browser context (HTTPS,
   except localhost). Do not send credentials, JWTs, or chat traffic over plain
   public HTTP.
10. **Container hardening:** the supplied Docker image currently runs as root.
    Before production use, evaluate running it as a non-root user and verify
    ownership/permissions for the persistent database and key volumes.

## 3. Required configuration and secrets

Configure these on the host/provider. Do not commit secret values to Git or put
them in a Docker image.

| Variable | Required before production? | Purpose / guidance |
|---|---:|---|
| `SECRET_KEY` | **Yes** | Set a unique, high-entropy secret. Docker Compose now fails configuration if it is missing. Do not use the example or development value. |
| `PORT` | Platform-dependent | The HTTP port. The container defaults to `5000`; PaaS platforms usually supply this variable. |
| `DATABASE_URI` | Recommended explicitly | Defaults to `sqlite:///certichat.db`, stored under Flask's `instance/` directory. Keep that directory persistent. |
| `CA_PRIVATE_KEY_PATH` | Keep stable | Defaults to `ca_private/ca_private.pem`. Back this up securely; never regenerate it casually. |
| `CA_CERTIFICATE_PATH` | Keep stable | Defaults to `ca_private/ca_cert.pem`. Back up with the matching CA private key. |
| `JWT_PRIVATE_KEY_PATH` | Keep stable | Defaults to `ca_private/jwt_private.pem`. Keep private and backed up securely. |
| `JWT_PUBLIC_KEY_PATH` | Keep stable | Defaults to `ca_private/jwt_public.pem`. Must match the private key. |
| `JWT_ACCESS_TOKEN_EXPIRES` | Optional | Defaults to `3600` seconds. Changing it changes token lifetime for newly issued tokens. |
| `CA_CERT_VALIDITY_DAYS` | Optional | Defaults to `365` days for newly issued user certificates. |

The CA key/certificate and JWT keypair are generated at startup only if their
configured files do not exist. Persist the files before a restart or
reprovisioning. Losing/replacing the CA key changes the issuing authority;
losing/replacing JWT keys invalidates existing tokens. Keep the database and
the corresponding CA/JWT key material in the **same backup/restore point**.

### Secret handling

- Keep `.env`, private keys, backups, and database files out of source control.
- Restrict host access to secrets and the `ca_private` storage.
- Do not paste private-key contents into tickets, chat, shell history, or build
  logs. If a deployment helper needs SSH access, provide only the local path to
  the private key, never its contents.
- Generate a separate secret/key set for each environment. Do not share
  development keys with production.
- Back up the CA key securely and test restoring a backup before relying on it.

## 4. Build and test before deploying

From the repository root, use Node.js 24 (the Docker frontend build uses
`node:24-alpine`) and Python 3.12 or another supported Python 3.11+ runtime.

```powershell
# Build the React/Vite production frontend
cd frontend
npm ci
npm run build
npm audit
cd ..

# Run the backend/API and regression tests
.\.venv\Scripts\pytest.exe tests -q
```

The frontend build must complete before starting Flask outside Docker. Confirm
that `app/static/dist/index.html` and its referenced `assets/` files exist.
These are generated build output; rebuild after frontend changes.

For a Docker build, the Dockerfile runs `npm ci` and `npm run build` in its
Node 24 build stage, then copies the output into the Python image.

Before deploying, inspect `git status --short` and ensure only intended,
reviewed files are included. Check that `.env`, `ca_private/`, database files,
and private key files are not tracked or in the Docker build context. The
repository's `.dockerignore` excludes `.env`, `ca_private/`, and `instance/`;
the runtime volumes provide persistence instead.

## 5. Docker Compose deployment

Docker Engine and the Docker Compose plugin must be installed on the host.
Create a deployment `.env` next to `docker-compose.yml` (this file is ignored
by Git) with a generated `SECRET_KEY`:

```dotenv
SECRET_KEY=replace-with-a-unique-high-entropy-value
```

Do not use the example string above. Then validate configuration and build:

```powershell
docker compose config -q
docker compose build
docker compose up -d
docker compose ps
docker compose logs --tail 100 certichat
```

Compose binds host port `127.0.0.1:5000` to container port `5000` and creates
persistent named volumes:

- `certichat_db` mounted at `/app/instance`
- `certichat_keys` mounted at `/app/ca_private`

Do not remove these volumes during an ordinary rebuild or upgrade. Removing a
volume can delete the database or CA/JWT keys and make the service unusable.
Back them up before upgrades, VM replacement, or changes to storage.

Compose binds the app port to `127.0.0.1:5000`, so it is only reachable on the
Docker host by default. For local testing, use `http://localhost:5000`. For
public use, configure DNS, HTTPS, and a reverse proxy on the host to that local
app port. Forward WebSocket/Upgrade traffic as well as ordinary HTTP. Expose
only ports required by the proxy and SSH; do not make the database or
private-key files remotely accessible.

## 6. Native/PaaS deployment

Use the platform's Python 3.12 runtime, persistent storage, environment
secrets, and WebSocket-capable routing. Configure:

- **Build command:**

  ```sh
  pip install -r requirements.txt
  cd frontend && npm ci && npm run build
  ```

- **Start command:** the repository's `Procfile` command:

  ```sh
  gunicorn --worker-class gthread -w 1 --threads 100 -b 0.0.0.0:$PORT wsgi:app
  ```

- **Persistent mounts:** `instance/` and `ca_private/` must survive restarts
  and deployments.
- **Environment:** define the configuration variables above in the provider's
  secret/environment-variable manager.
- **Networking:** enable HTTPS and WebSocket support. Verify that Socket.IO
  is not blocked by a proxy, CDN, or platform setting.

The `Procfile` starts the Python app; it does not install Node.js or build the
React app by itself. A PaaS build that skips `npm ci && npm run build` may start
successfully but will return a missing-file error for the UI.

## 7. Oracle Cloud VM preparation

For the planned self-hosted route, prepare these items before requesting or
performing a deployment:

- Create an eligible Linux VM in a region with available Always Free capacity.
- Record its public IP and, if available, DNS name.
- Set up SSH access and confirm it works from the deployment machine.
- Keep the SSH private key local; share its **path** only when a deployment
  task needs it, never the key contents.
- Configure Oracle Cloud networking/security lists and the VM firewall:
  allow SSH from a restricted source; allow public HTTPS (443), and HTTP (80)
  only if needed for certificate issuance/redirects. Do not expose SQLite or
  CA key storage.
- Install Docker Engine and the Compose plugin from their official
  distribution instructions.
- Decide where persistent application data and encrypted backups will live.
- Set DNS to the VM and configure an HTTPS reverse proxy before inviting users.

Never open inbound access to every service just because the VM is reachable.
For routine automated deployment, a hostname, public IP, SSH username, local
private-key path, and confirmation that the VM is ready are sufficient. Do not
send private-key contents or app secrets in the conversation.

## 8. Post-deployment verification checklist

Run these checks against the final HTTPS origin:

1. Confirm `/`, `/login`, `/register`, `/chat`, and `/admin/` serve the React
   app and its `/static/dist/assets/...` bundle loads without 404s.
2. Confirm `GET /api/pki/ca-cert` returns a CA certificate and
   `GET /api/pki/crl` returns a PEM CRL.
3. Confirm a protected API request without a token is rejected (for example,
   `GET /api/auth/me`).
4. Register and log in with test accounts; verify logout and disabled-account
   rejection.
5. In two separate browser profiles, generate keys, request both certificate
   types, open a conversation, send a message, and verify decryption/signature
   behavior. Do not use real or sensitive messages for initial smoke tests.
6. Check the browser console and server logs for errors; check that Socket.IO
   establishes a live connection and messages arrive without polling-only
   behavior.
7. Confirm a restart preserves test users, certificates, and messages, and
   that CA/JWT keys remain the same.
8. Confirm HTTPS redirect/certificate behavior, WebSocket upgrade behavior,
   backups, and any configured alerts/monitoring.
9. Remove or disable temporary test accounts and verify the admin role was not
   exposed through registration.

There is no dedicated health-check endpoint at present. A successful response
from the UI alone does not prove that the database, authentication, PKI,
messaging, and Socket.IO flows all work.

## 9. Backups, upgrades, and rollback

- Before a release, back up the SQLite database and key directory together.
- Encrypt backups, restrict access, and verify restore procedures.
- Keep the prior image/build available for rollback, but do not roll back by
  restoring only code if schema/data changes have occurred.
- Schema changes are applied by the app's startup migration helper. Test
  upgrades against a copy of the real database before applying them to the
  only production copy.
- Preserve key paths and key file permissions across restarts. Never delete
  or regenerate CA/JWT keys to troubleshoot an unrelated app error.
- Review logs and monitoring after each release; the app currently has no
  configured external error drains or alert destination by default.
