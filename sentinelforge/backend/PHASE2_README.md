# SentinelForge AI — Phase 2: Repository Integration

Builds on Phase 1's auth/RBAC foundation. This phase adds:
- **Projects**: create and list, scoped to the owning user (ADMIN sees all)
- **Repositories**: connect a real GitHub repository by URL; the system validates it exists via the GitHub API and records its default branch
- **Branches**: automatically synced from GitHub on connect, with a manual `/sync` endpoint to refresh later
- **Scans**: trigger a scan against a branch — creates a `PENDING` scan record (the actual scanning engine arrives in Phase 3)

16 new automated tests (34 total with Phase 1), all passing.

## Why this phase is scoped the way it is

Phase 2 deliberately stops at **persisting the scan request**, not running one. That's not a shortcut — it's the correct boundary: the API contract for "trigger a scan" (`POST /scans` → a `Scan` row in `PENDING` status) is now stable and testable *before* the scanner engines exist. Phase 3 introduces Celery and the actual scanners that pick up `PENDING` scans and move them to `RUNNING` → `COMPLETED`, without needing to change this API.

Similarly, only **GitHub** is wired up (not GitLab yet), because the `Repository.provider` field already supports either value — GitLab is a second integration module behind the same interface, not a redesign.

## New Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/v1/projects` | ADMIN/SECURITY_ANALYST/DEVELOPER | Create a project |
| GET | `/api/v1/projects` | any authenticated | List your projects (ADMIN sees all) |
| GET | `/api/v1/projects/{id}` | owner or ADMIN | Get one project |
| POST | `/api/v1/projects/{id}/repositories` | ADMIN/SECURITY_ANALYST/DEVELOPER | Connect a GitHub repo |
| GET | `/api/v1/projects/{id}/repositories` | owner or ADMIN | List a project's repos |
| GET | `/api/v1/repositories/{id}/branches` | owner or ADMIN | List a repo's branches |
| POST | `/api/v1/repositories/{id}/sync` | ADMIN/SECURITY_ANALYST/DEVELOPER | Re-fetch branches from GitHub |
| POST | `/api/v1/scans` | ADMIN/SECURITY_ANALYST/DEVELOPER | Trigger a scan (creates PENDING record) |
| GET | `/api/v1/scans` | any authenticated | List scan history (optional `?branch_id=`) |
| GET | `/api/v1/scans/{id}` | owner or ADMIN | Get one scan |

`PROJECT_MANAGER` has owner-scoped read access only, like other non-admin roles, and cannot create/connect/trigger. Team membership is not implemented.

## How GitHub Connection Works

1. You `POST` a GitHub URL (e.g. `https://github.com/octocat/Hello-World`).
2. The server calls the real GitHub REST API to confirm the repo exists and fetch its default branch.
3. It also fetches the full branch list and stores each branch as a row.
4. If the repo doesn't exist, isn't accessible, or the URL is malformed, you get a clean `400`/`422` — never a crash.

**On GitHub's rate limit:** unauthenticated requests are capped at 60/hour per IP by GitHub itself (not something we control). Pass an `access_token` in the connect request (a GitHub personal access token) to raise that to 5,000/hour and to access private repos:
```json
{
  "url": "https://github.com/your-org/your-repo",
  "access_token": "ghp_xxxxxxxxxxxx"
}
```
The token is used only for that request and is **never stored** — a proper encrypted credential store for saved tokens is planned as Phase 11 hardening, not before.

## Setup (same as Phase 1, nothing new to install beyond `httpx`)

```bash
cd backend
python3 -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# set JWT_SECRET_KEY as in Phase 1
python3 -m alembic upgrade head
python3 -m uvicorn app.main:app
```

## Manual Verification Checklist

1. Register + login (from Phase 1).
2. `POST /api/v1/projects` with `{"name": "Demo Project"}` → `201`.
3. `POST /api/v1/projects/{id}/repositories` with a real public GitHub URL, e.g. `https://github.com/octocat/Hello-World` → `201` with `default_branch: "main"`.
   - If you get `400: GitHub API rate limit exceeded`, wait an hour or pass a personal access token — this is GitHub's limit, not a bug.
4. `GET /api/v1/repositories/{id}/branches` → should list `main` and any other branches the repo has.
5. `POST /api/v1/scans` with `{"branch_id": "<branch id from step 4>"}` → `201` with `status: "PENDING"`.
6. `GET /api/v1/scans?branch_id=<id>` → shows your triggered scan.
7. Log in as a second user, try to connect a repo to the *first* user's project → expect `404` (not `403` — we don't reveal the project exists).

## Running Tests

```bash
python3 -m pytest app/tests/ -v
```
Expected: **34 passed**. The 16 new tests cover project ownership/RBAC, GitHub connection (mocked, so no network/rate-limit dependency), branch syncing, and scan triggering — including the cross-user isolation checks (can't see/touch another user's projects or trigger scans on their branches).

## Next: Phase 3

Security scanning engine — Celery workers pick up `PENDING` scans, run actual code/dependency/secret scanners against the connected repository, and populate the `Finding` table this phase's `Scan` records point to.
