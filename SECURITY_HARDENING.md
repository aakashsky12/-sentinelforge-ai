# SentinelForge AI — security hardening update (Phase 9)

This is an in-place update for SentinelForge_Final, including the updated dashboard.
It is not a new installation. It contains only changed source files, tests and documentation.
Keep the original full release and a private backup of your data.

## Windows upgrade

1. Stop the running API and its worker with Ctrl+C in the terminal that launched the start script. Confirm neither is using the database. Do not run an old worker against a newly migrated database.
2. From the SentinelForge_Final root, make a private backup of the local SQLite database and .env. This example assumes the default SQLite location (if DATABASE_URL points elsewhere, back up that database instead).
   ```powershell
   $backup = Join-Path $env:USERPROFILE ("Desktop\SentinelForge-backup-" + (Get-Date -Format yyyyMMdd-HHmmss))
   New-Item -ItemType Directory -Path $backup | Out-Null
   Copy-Item .\sentinelforge\backend\sentinelforge.db $backup
   Copy-Item .\sentinelforge\backend\.env $backup
   ```
   Do not share these backup files or commit them.
3. Extract this update into the existing SentinelForge_Final root, overwriting source only.
   ```powershell
   Expand-Archive -LiteralPath "$env:USERPROFILE\Downloads\SentinelForge_Security_Hardening_Update.zip" -DestinationPath . -Force
   ```
4. Run the existing launch script:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-SentinelForge.ps1 -Port 8002
   ```
   It applies the new Alembic revision before starting the worker. If migration fails, stop and inspect the error. Existing case-insensitive duplicate emails require a deliberate operator resolution; the migration refuses to merge accounts. Do not delete or reset the database.
5. Open http://127.0.0.1:8002. Use Ctrl+F5 and sign in again with your existing account. Prior sessions are deliberately invalidated. Existing projects and scan findings are retained; new rules apply when you rescan.

## Improvements
- Revocable server-side JWT sessions; one-time refresh rotation and fixed lifetime. Signing keys must be strong in all environments. Old sessions are invalidated rather than migrated.
- Case-insensitive account uniqueness and login, generic login failures and auditing, lockout reset and per-peer authentication request limits in a single API process.
- Canonical public repository identity, active-job uniqueness at database level, interrupted scan recovery after 20 minutes, and sorted findings.
- More static secret, Python and Docker rules; fingerprints survive line-only shifts but ordinal identities can change when an earlier matching occurrence is added or removed.
- Safety caps on archive members and stored findings retain partial evidence and force release BLOCK, even when optional intelligence coverage is configured. Dashboard explains the limit.
- A review-driven regression suite covers auth, scanner boundaries, integration errors and isolation.

## Design choices and limits
Public GitHub repositories only. Tokens, if supplied for a public repository metadata check, are never persisted. Project managers can read their own projects, not other users' projects; shared team membership is outside the MVP. Two supplied review tests assumed private-repository support and cross-owner manager access: they were replaced with tests for the actual, safer contract; the scanner boundary tests explicitly enforce partial-evidence blocking. Exact-pin checks for extras and markers use deterministic OSV mocks, not live calls.

This update is a single-worker, single-API-process student deployment. The IP throttle is not a distributed rate limiter. Scanning is limited to supported static rules and declared PyPI pins; it is not runtime exploitability analysis, a full dependency resolver or production certification. No automatic code changes or secret collection. Previously reported dependency advisories still need review.

## Verification
See VERIFICATION.md for observed release tests. PostgreSQL/Docker runtime, GitHub-hosted Actions, a live hosted AI provider and local Windows validation of this update remain pending. Historical findings are not rewritten; duplicate historical repositories are kept. If an existing branch had multiple active jobs, extra jobs are marked FAILED rather than deleted.
