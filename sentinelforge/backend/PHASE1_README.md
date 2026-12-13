# SentinelForge AI — Phase 1: Architecture, Database, Authentication & RBAC

This phase delivers a runnable backend with:
- Full normalized PostgreSQL schema (20 tables) covering the entire platform design, via Alembic migrations
- JWT-based authentication (access + refresh tokens)
- Argon2id password hashing (OWASP-recommended)
- Role-Based Access Control (ADMIN / SECURITY_ANALYST / DEVELOPER / PROJECT_MANAGER)
- Account lockout after repeated failed logins
- Append-only audit logging of security-sensitive actions
- 18 passing automated tests (auth + RBAC + lockout)

## Why this matters (for your viva/interview)

Every later phase (scanning, risk scoring, AI) hangs off this schema and this auth layer.
Getting RBAC and audit logging right *now* means every future feature inherits security
by default instead of bolting it on later — this is the actual meaning of "DevSecOps"
rather than just a buzzword in the project title.

## Project Structure

```
sentinelforge/
├── docker-compose.yml
└── backend/
    ├── app/
    │   ├── main.py              # FastAPI app, security headers, CORS
    │   ├── database.py          # SQLAlchemy engine/session
    │   ├── db_types.py          # Portable GUID/JSON types (SQLite dev, Postgres prod)
    │   ├── core/config.py       # Environment-driven settings
    │   ├── models/               # All 20 ORM models (users, findings, risk, audit, ...)
    │   ├── schemas/auth.py       # Pydantic request/response schemas
    │   ├── security/
    │   │   ├── hashing.py        # Argon2 password hashing
    │   │   ├── jwt.py             # Access/refresh token creation & verification
    │   │   ├── rbac.py            # get_current_user / require_role dependencies
    │   │   └── lockout.py         # Brute-force lockout policy
    │   ├── audit/service.py      # record_audit_event()
    │   ├── api/routes/
    │   │   ├── auth.py            # /register /login /refresh /logout /me
    │   │   └── users.py           # ADMIN-only /users (RBAC demo route)
    │   └── tests/                # pytest suite (18 tests)
    ├── alembic/                  # Migrations (initial schema + role seed)
    ├── requirements.txt
    ├── Dockerfile
    └── .env.example
```

## Setup — Option A: Quick local run (SQLite, zero external services)

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Generate a real secret and paste it into .env as JWT_SECRET_KEY:
python3 -c "import secrets; print(secrets.token_urlsafe(64))"

python3 -m alembic upgrade head
python3 -m uvicorn app.main:app --reload
```

Server is now at http://127.0.0.1:8000, interactive docs at http://127.0.0.1:8000/docs.

## Setup — Option B: Full stack with Postgres + Redis (recommended before Phase 3+)

```bash
cp backend/.env.example backend/.env
# edit backend/.env: set DATABASE_URL to the Postgres line (already provided, commented out)
# and set a real JWT_SECRET_KEY

docker compose up --build
```

This starts Postgres, Redis, runs migrations automatically, then starts the API on port 8000.

## Environment Variables (backend/.env)

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | SQLite for local dev, Postgres connection string for real use |
| `JWT_SECRET_KEY` | Must be a long random value — never commit a real one |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Default 30 |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Default 7 |
| `MAX_FAILED_LOGIN_ATTEMPTS` | Default 5 — triggers account lockout |
| `ACCOUNT_LOCKOUT_MINUTES` | Default 15 |

## Database Migrations

```bash
# Apply all migrations
python3 -m alembic upgrade head

# After changing a model, autogenerate the next migration
python3 -m alembic revision --autogenerate -m "describe your change"

# Roll back one step
python3 -m alembic downgrade -1
```

## API Examples

**Register:**
```bash
curl -X POST http://127.0.0.1:8000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@sentinelforge.io","full_name":"Dana Developer","password":"DevPass123!"}'
```

**Login:**
```bash
curl -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@sentinelforge.io","password":"DevPass123!"}'
```

**Call a protected route:**
```bash
curl http://127.0.0.1:8000/api/v1/auth/me \
  -H "Authorization: Bearer <access_token>"
```

**ADMIN-only route (403 for non-admins):**
```bash
curl http://127.0.0.1:8000/api/v1/users \
  -H "Authorization: Bearer <admin_access_token>"
```

## Running & Verifying Tests

```bash
cd backend
python3 -m pytest app/tests/ -v
```

Expected: **18 passed**. Tests cover:
- Registration (success, weak password rejected, duplicate email rejected, invalid role rejected)
- Login (success, wrong password, nonexistent user — generic error either way)
- JWT (`/me` requires a valid token, refresh token issues new access token, an access token cannot be used as a refresh token)
- RBAC (ADMIN can list users; DEVELOPER/SECURITY_ANALYST/PROJECT_MANAGER get 403; no token gets 401)
- Account lockout (locks after 5 failed attempts → 423; a successful login resets the counter)

## Manual Verification Checklist

1. `curl http://127.0.0.1:8000/health` → `{"status":"ok", ...}`
2. Register a developer. Administrator roles must be assigned through trusted database administration, never public registration.
3. Log in as DEVELOPER, call `GET /api/v1/users` → expect `403`.
4. Log in as ADMIN, call `GET /api/v1/users` → expect `200` with both users listed.
5. Attempt login with a wrong password 5 times, then try the correct password → expect `423 Locked`.
6. Open `/docs` and confirm every route has explicit request/response schemas (no untyped `dict` bodies).

## Security Notes (self-review before moving to Phase 2)

- Passwords hashed with Argon2id, never logged or returned in any response.
- Login errors are intentionally generic ("Invalid email or password") whether the account exists or not, to avoid user-enumeration.
- JWTs carry a `jti` claim so a Redis-backed revocation list can be added later without a token-format change (planned for Phase 11 hardening).
- Audit log table has no update/delete endpoint — it is append-only by design.
- `.env` is gitignored; `.env.example` contains no real secrets.
- CORS is restricted to the known frontend origin, not `*`.

## Next: Phase 2

Repository integration — connecting GitHub/GitLab, listing branches, and persisting `Project` → `Repository` → `Branch` records tied to the authenticated user, with scan-trigger scaffolding ready for Phase 3's scanning engine.
