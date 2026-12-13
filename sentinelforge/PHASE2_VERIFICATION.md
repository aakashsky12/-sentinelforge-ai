# Phase 2 security update

Based on the original uploaded Phase 2 source. No schema changes.

- Public registration rejects role fields and assigns DEVELOPER server-side.
- Scan listing enforces project ownership, including unfiltered requests.
- Test-only role assignment preserves RBAC coverage.
- Staging/production reject short and placeholder JWT secrets; development still requires a locally generated secret for safe use.
- Production disables all documentation endpoints.
- Project managers retain owner-scoped read permissions; no team membership or global access was added.
- Git/Docker ignore rules exclude local secrets and caches. Compose requires POSTGRES_PASSWORD in the root environment or root .env; use a URL-safe random password. Database and Redis ports are no longer published.

## Verification
40 tests passed, no warnings with a generated JWT secret (5.73 seconds). Fresh SQLite migrations and API smoke test passed. Uvicorn health endpoint tested over localhost.
Test environment: Linux, Python 3.13.5, FastAPI 0.128.2, SQLAlchemy 2.0.50, Pydantic 2.13.5; original pinned requirements were retained and not independently verified in this environment.

## Remaining limitations
Docker, PostgreSQL, live GitHub success path and Windows runtime are not verified. GitHub tests use mocks. Scan requests remain PENDING by design until Phase 3. Other hardening items (token revocation, rate limiting, pagination, lockout expiry, etc.) remain open. Existing accounts created before this update must be reviewed for unauthorized elevated roles.

## Windows startup
Extract to a new folder; keep your existing project and database backed up. Open PowerShell in sentinelforge/backend. Run each command separately:

    python -m venv venv
    .\venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    Copy-Item .env.example .env
    python -c "import secrets; print(secrets.token_urlsafe(64))"

Replace JWT_SECRET_KEY in backend/.env with the generated value. Then:

    python -m alembic upgrade head
    python -m pytest app/tests/ -q
    python -m uvicorn app.main:app

Open http://127.0.0.1:8000/docs. Register without a role field. Login via JSON and use the returned access token in an Authorization: Bearer header. Swagger OAuth login mismatch remains a known limitation.
