# SentinelForge AI — operation and demonstration

## Local launch (recommended)

From the extracted full release root, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-SentinelForge.ps1 -Port 8002
```

Use http://127.0.0.1:8002. A browser opens manually; the command keeps API and worker running. The loopback-only host avoids exposing the development environment. To use an existing database, stop its previous processes, back up the DB and .env, copy new source into the existing working tree, preserve the real .env, then run the script there. Never copy over .git, venv, real .env or databases.

If you already have a venv, a **clean venv is recommended** because direct requirements have been upgraded and unused packages removed. The fresh extracted folder is the easiest method.

### Manual launch

```powershell
cd .\sentinelforge\backend
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env # only if .env does not exist
$secret = python -c "import secrets; print(secrets.token_urlsafe(64))"
(Get-Content .env) -replace '^JWT_SECRET_KEY=.*$', "JWT_SECRET_KEY=$secret" | Set-Content .env
Remove-Variable secret
python -m alembic upgrade head
python -m uvicorn app.main:app --port 8002
```

In a separate activated terminal in the same backend directory:

```powershell
python -m app.workers.scan_worker
```

Use the application at / (not /docs). Swagger at /docs is a developer tool in development. The health endpoint /health confirms API process availability. Run `python -m pytest app/tests -q` for the regression tests.

If you get "port already in use", select another port or stop your own old server. If SQLite says locked, stop duplicate workers/servers before trying again. One worker is supported. Old RUNNING scans exceeding 20 minutes are failed by the polling worker and can be retriggered.

## Five-minute viva demo

1. Register an account and sign in.
2. Create a synthetic demo workspace in development mode. The banner labels synthetic findings explicitly.
3. Explore severity distribution, active findings and priority. Open a scan; note its gate blocks.
4. Filter Critical or High, review a finding, generate guidance, approve or reject, and acknowledge it with a reason. Approval never edits source; triage is audited.
5. Export CSV/JSON or declared dependency inventory. Visit Activity to show audit actions.
6. For a real demonstration, create a project and connect your own public repository; choose a branch and run a scan. The worker downloads the commit and checks static rules and exact PyPI pins. Wait for COMPLETED; separately verify OSV coverage COMPLETE rather than assuming a scan always received intelligence.
7. Change a project release threshold to demonstrate configurable policy. A synthetic gate cannot pass; supported real scans can pass only when rules and configured coverage conditions permit.

If GitHub or OSV is blocked by your network, the demo still works. If a managed network requires a trusted HTTPS proxy, set GITHUB_HTTPS_PROXY and OSV_HTTPS_PROXY in backend/.env, optionally GITHUB_CA_BUNDLE and OSV_CA_BUNDLE for your organization's trusted CA. Never turn off TLS verification. Proxy values are operator-only configuration. GitHub download remains limited to public repositories.

## API map (authenticated unless noted)

- /api/v1/auth/register, /login, /refresh, /me, /logout: accounts.
- /api/v1/projects and nested /repositories, /api/v1/repositories/{id}/branches and /sync: scope and integration.
- /api/v1/scans: queue/history; /scans/{id}, /findings: details.
- /api/v1/workspace: branch summary; /scans/{id}/posture and /gate: explainable priority and decision; PUT /projects/{id}/policy.
- PATCH /api/v1/findings/{id}: status and review reason.
- GET/POST /api/v1/findings/{id}/suggestions and PATCH /suggestions/{id}: generate/review text guidance.
- GET /api/v1/scans/{id}/report, /report.csv and /sbom: authenticated evidence exports (the inventory is declared pins only, custom JSON, not a certified CycloneDX SBOM).
- /api/v1/audit, /notifications and PATCH /notifications/{id}/read: activity and alerts.
- POST /api/v1/demo: development-only synthetic fixture.
- /api/v1/users and PATCH /users/{id}/role: admin-only.

A trusted machine operator can promote an existing registered user with `python -m app.commands.admin user@example.com`; there is no default admin or public role elevation. Sign in again. Non-admin users are owner-scoped; project managers are read-only on existing owned projects. Shared project membership is not implemented.

## Optional AI (disabled by default)

Set OPENAI_API_KEY and OPENAI_MODEL in backend/.env on your own machine, then restart. Set a model you have API access to; never paste the key into chat or commit it. The UI separately requests explicit confirmation when generating hosted AI suggestions. Only enumerated finding category/severity/advisory presence are sent; the response is stored as untrusted text, with local category guidance and a human approval decision. This does not create or apply patches. No API charges are necessary for the normal workflow. No real provider call was used during verification.

## CI usage

A strong JWT signing key is required even for development and CLI imports; the start script creates it for a new local installation. The CI report job uses an ephemeral random signing key. Do not set or commit real signing keys in workflow source.

The included GitHub Actions workflow runs tests on Python 3.11 and 3.12 and produces a report artifact on push/PR. In the backend folder:

```powershell
python -m app.cli_scan --repo ../.. --output report.json
python -m app.cli_scan --repo ../.. --output report.json --threshold HIGH --enforce
```

The CLI uses Git's tracked HEAD archive, not the working directory. Exit 0 = report generated (or enforcing gate passed), 1 = scan failed, 2 = enforcing gate blocked. An OSV outage is visible and blocks an enforcing default gate. Review findings before enabling required branch protection.

## Docker + PostgreSQL (configuration supplied, not live verified)

In sentinelforge/backend create .env from its example and set a unique random JWT secret. In sentinelforge/ create a separate .env containing POSTGRES_PASSWORD generated locally (URL-safe characters only). From sentinelforge/ run:

```powershell
docker compose up --build -d
docker compose ps
docker compose logs -f backend worker
```

One-shot migration precedes API and worker. PostgreSQL is not bound to a public host port; API listens on 127.0.0.1:8000. Non-root image runtime is configured. The database volume retains data; do not run `docker compose down -v` unless you intentionally want to delete it. Docker Desktop is needed on Windows. Do not deploy publicly without TLS, hardened authentication/authorization, abuse controls, updated dependency review and a security review.

## Interpretation

Risk = published CVSS ×10 if available; otherwise NONE 0, LOW 25, MEDIUM 50, HIGH 75, CRITICAL 95, UNKNOWN review-priority 50. Unknown is not a severity assertion. Unrated active findings always block. Default gate blocks HIGH/CRITICAL and incomplete supported coverage; manually dismissed/fixed findings no longer count active, so audit decisions and rescan. Findings may be false positives or share advisory aliases. OSV data changes over time. This is not a full enterprise vulnerability scanner and not a production security attestation.

## Git update

Do not blindly overwrite your uncommitted Phase 4 branch. Save your changes first. The final source ZIP is independent of .git. To integrate after local verification, review `git status`, copy source files preserving .git/.env/DB/venv, run tests, stage only source and inspect `git diff --cached` before committing. The final release is not pushed automatically.
