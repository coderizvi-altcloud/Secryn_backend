# API Key Lister

A FastAPI service that lets users register via Google OAuth, enroll in
mandatory TOTP MFA, and securely store/rotate third‑party API keys (AES‑256‑GCM
encryption at rest). A background loop emails users before keys expire.

## Stack

- **FastAPI** (async) + **SQLAlchemy 2.0** async ORM
- **Neon PostgreSQL** (asyncpg) + **Alembic** migrations
- **Redis** (Upstash/Neon) — JTI revocation, refresh‑token rotation, rate limiting
- **PyJWT** access/refresh tokens with OAuth2 scopes
- **PyOTP** TOTP MFA (mandatory before feature routes are usable)

## Local development

Requires Python ≥ 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync                # create .venv and install deps
cp .env.example .env   # fill in DB/Redis/Google values
uv run alembic upgrade head   # apply migrations
uv run uvicorn main:app --reload
```

Open http://127.0.0.1:8000/docs.

## Configuration

All settings come from `.env` (see `.env.example`). Key items:

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL` | Neon `postgresql://...?sslmode=require&channel_binding=require` |
| `REDIS_URL` / `RATE_LIMIT_STORAGE_URI` | `redis://default:PASSWORD@HOST:PORT` (Neon Redis needs a password; use `rediss://` only if your provider requires TLS) |
| `GOOGLE_CLIENT_ID` | Enables server‑side verification of Google ID tokens |
| `ADMIN_EMAILS` | Comma‑separated emails granted the `admin` scope |
| `SECRET_KEY` / `REFRESH_SECRET_KEY` | 32‑byte hex; generate with `openssl rand -hex 32` |

> **Redis note:** This project's hosted Neon Redis requires a password and
> exposes a plaintext port. Set `REDIS_URL=redis://default:PASSWORD@HOST:PORT`
> (same for `RATE_LIMIT_STORAGE_URI`). If your provider requires TLS, use the
> `rediss://` scheme instead. Verify with `redis-cli -u <url> ping`. Without
> working Redis, token refresh/revocation, login lockout, and rate limiting
> will fail.

## Running tests

```bash
timeout 90 .venv/bin/python -m pytest -q
```

## Deployment

### Docker

```bash
cp .env.example .env    # configure
docker compose up --build
```

The `Dockerfile` installs dependencies with `uv`, runs as a non‑root user, and
exposes a `/health` probe that reports DB/Redis readiness. Add a `healthcheck`
or use the baked‑in `HEALTHCHECK`.

### Migrations

Run Alembic as a one‑off before rolling out a new version (needs the async URL
handling already present in `alembic/env.py`):

```bash
UVICORN="" .venv/bin/alembic upgrade head
```

## Security model

- **Google OAuth (prod)** — when `GOOGLE_CLIENT_ID` is set, `/auth/login`
  verifies the client ID token against Google before trusting any claims.
  Without it (development), the client‑supplied profile is trusted.
- **Mandatory MFA** — new users get only `pending:mfa` scope until they enroll.
- **Admin** — the `admin` scope is only granted to emails in `ADMIN_EMAILS`.
- **At‑rest encryption** — AES‑256‑GCM with per‑key nonce and PBKDF2‑derived key.
- **Token hygiene** — refresh/logout tokens travel in the request body, never
  in query strings.

## Project layout

```
main.py                 # FastAPI app / lifespan / /health
app/
  api/endpoint/         # auth, users, api_keys, admin routes
  core/                 # config, security, database, redis, rate_limit, middleware
  services/             # auth (MFA), api, email (reminder loop), google_oauth, encryption
  crud/  models/  schemas/
alembic/                # async migrations
tests/                  # unit route tests (34) + fixtures
```
# Secryn
