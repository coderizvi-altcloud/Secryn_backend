# 🔑 API Key Lister

A secure backend service for storing, managing, and rotating third‑party API
keys — built with **FastAPI**. Users sign in with **Google OAuth**, are required
to enroll in **TOTP two‑factor authentication**, and can then store API keys
that are **encrypted at rest** (AES‑256‑GCM). A background loop emails users
before their keys expire.

## ✨ Features

- **Google OAuth login** — server‑side ID‑token verification (client profile
  trusted in development only).
- **Mandatory TOTP MFA** — new accounts are locked with a `pending:mfa` scope
  until they enroll; every feature route requires full authentication.
- **Secure key storage** — API keys are encrypted with **AES‑256‑GCM** using a
  per‑user passphrase derived via PBKDF2 (600k iterations), so the server is
  **zero‑knowledge** for your data.
- **Key management** — list, rotate, retrieve, soft‑delete and restore API
  keys, with per‑key expiry tracking.
- **Expiry reminders** — a background loop emails key owners before their keys
  expire (Gmail SMTP).
- **Token hygiene** — JWT access/refresh pair with OAuth2 scopes, JTI‑based
  revocation in Redis, refresh‑token rotation, and login lockout after repeated
  failures.
- **Rate limiting** — per‑route limits backed by Redis.

## 🧱 Tech stack

| Layer        | Technology                                                         |
|--------------|--------------------------------------------------------------------|
| API          | [FastAPI](https://fastapi.tiangolo.com/) (async)                   |
| ORM          | SQLAlchemy 2.0 (async)                                             |
| Database     | PostgreSQL (Neon) via asyncpg + Alembic migrations                 |
| Cache / queue| Redis (Upstash / Neon)                                             |
| Auth         | PyJWT, PyOTP, Google OAuth                                         |
| Crypto       | `cryptography` (AES‑256‑GCM)                                       |
| Email        | Gmail SMTP via aiosmtplib                                          |
| Lang / tooling | Python ≥ 3.12 · [uv](https://docs.astral.sh/uv/) · Docker       |

## 🚀 Quick start

Requires **Python ≥ 3.12** and [uv](https://docs.astral.sh/uv/).

```bash
# 1. Install dependencies
uv sync

# 2. Configure environment
cp .env.example .env      # then fill in DB / Redis / Google values

# 3. Apply database migrations
uv run alembic upgrade head

# 4. Run the server
uv run uvicorn main:app --reload
```

Open the interactive docs at <http://127.0.0.1:8000/docs>.

### Using Docker

```bash
cp .env.example .env      # configure
docker compose up --build
```

> The image runs as a non‑root user, installs deps with `uv`, and exposes a
> `/health` readiness probe that reports DB/Redis status.

## ⚙️ Configuration

All settings are read from `.env` (see [`.env.example`](.env.example) for the
full template). Key items:

| Variable              | Purpose                                             |
|-----------------------|-----------------------------------------------------|
| `DATABASE_URL`        | Neon `postgresql://...?sslmode=require&channel_binding=require` |
| `REDIS_URL` / `RATE_LIMIT_STORAGE_URI` | `redis://default:PASSWORD@HOST:PORT` |
| `GOOGLE_CLIENT_ID`    | Enables server‑side verification of Google ID tokens |
| `ADMIN_EMAILS`        | Comma‑separated emails granted the `admin` scope    |
| `SECRET_KEY` / `REFRESH_SECRET_KEY` | 32‑byte hex — generate with `openssl rand -hex 32` |
| `GOOGLE_SMTP_EMAIL` / `GOOGLE_SMTP_PASSWORD` | Gmail app password for reminder emails |

> **Redis note:** the hosted Redis used here requires a password and exposes a
> plaintext port, so set `REDIS_URL=redis://default:PASSWORD@HOST:PORT`. If your
> provider requires TLS (e.g. Upstash), use the `rediss://` scheme. Verify with
> `redis-cli -u <url> ping`. Without working Redis, token refresh/revocation,
> login lockout, and rate limiting will fail.

## 🔐 Security model

- **Google OAuth (prod)** — when `GOOGLE_CLIENT_ID` is set, `/auth/login`
  verifies the client ID token against Google before trusting any claims.
  Without it (development), the client‑supplied profile is trusted.
- **Mandatory MFA** — new users get only the `pending:mfa` scope until they
  enroll in TOTP; all feature routes require `get_fully_authenticated_user`.
- **Admin** — the `admin` scope is granted only to emails in `ADMIN_EMAILS`,
  gating the `/admin/*` endpoints.
- **At‑rest encryption** — AES‑256‑GCM with per‑record nonce and a
  PBKDF2‑derived per‑user key; MFA secrets are encrypted with a server‑derived
  key.
- **Token hygiene** — refresh/logout tokens travel in the request body, never
  in query strings, and are revocable.
- **Defense in depth** — security headers (CSP, HSTS, nosniff), CORS policy,
  secure-by-default settings.

## 📦 API overview

All routes are mounted under `/api/v1`.

| Area    | Endpoints |
|---------|-----------|
| Auth    | `POST /auth/login`, `/mfa/enroll/start`, `/mfa/enroll/confirm`, `/mfa/verify`, `/refresh`, `/logout` |
| Users   | `GET`/`PATCH`/`DELETE /users/me`, `POST /users/me/restore` |
| API keys| `POST`/`GET /api-keys`, `GET`/`PATCH`/`DELETE /api-keys/{id}`, `POST /api-keys/{id}/restore`, `POST /api-keys/{id}/decrypt` |
| Admin   | `GET /admin/stats`, `GET /admin/users` (requires `admin` scope) |

## 🗂️ Project layout

```
main.py                   # FastAPI app, lifespan, / and /health
app/
  api/endpoint/           # auth, users, api_keys, admin routes
  core/                   # config, security, database, redis, rate_limit, middleware, exceptions
  services/               # auth (MFA), api, email (reminder loop), google_oauth, encryption
  crud/                   # async DB operations (user, api)
  models/                 # SQLAlchemy models (user, api, base, mixin)
  schemas/                # Pydantic schemas (user, api)
  utils/                  # shared async HTTP client
alembic/                  # async migrations (Alembic)
tests/                    # unit route tests + fixtures
Dockerfile                # multi-stage uv build, non-root, HEALTHCHECK
docker-compose.yml        # single web service, .env-driven
```

## 🧪 Running tests

```bash
timeout 90 .venv/bin/python -m pytest -q
```

## 🗃️ Migrations

Run Alembic as a one‑off before rolling out a new version:

```bash
UVICORN="" .venv/bin/alembic upgrade head
```

## 🚢 Deployment

The project is ready for [FastAPI Cloud](https://fastapi.tiangolo.com/cloud/)
(see `.fastapicloud/cloud.json`) and Docker. The `Dockerfile` installs deps
with `uv --frozen --no-dev`, runs as a non‑root user, and starts two uvicorn
workers — it expects `DATABASE_URL` and `REDIS_URL` to be provided via
environment or a mounted `.env`.

## 📄 License

MIT
