# SentinelForge AI — DevSecOps security workspace

**SentinelForge AI helps developers find and prioritize security risks in source repositories before deployment.** Connect a public GitHub repository, run a read-only scan of a pinned commit, review code and dependency findings, decide a release gate, prepare remediation guidance, and export evidence. A browser dashboard and a synthetic demo mode are included.

Final-year Computer Engineering project by **Akash Kumar Prasad**.

## Quick start on Windows

Install Python 3.11 or 3.12. Extract the full release ZIP into a **new** folder and open PowerShell there. Run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-SentinelForge.ps1 -Port 8002
```

This installs pinned dependencies, creates a random local JWT secret only if .env is absent, migrates the local SQLite database, starts the background worker and starts the API. Open **http://127.0.0.1:8002**. Register your own account; no default password or API key is shipped. Sign in and choose **Create demo workspace** for an offline demonstration or **New project → Connect repository → Run scan** for real public GitHub scanning. The demo is explicitly synthetic and always blocks release authorization.

For separate terminals or Docker, see [RUNBOOK.md](RUNBOOK.md). Stop the server with Ctrl+C. Never upload .env, the local database or virtual environment.

## What is included

| Phase | Delivered capability |
|---|---|
| 1 | FastAPI backend, SQLAlchemy models, Alembic migrations, Argon2, JWT, roles, lockouts, audit |
| 2 | Projects, public GitHub metadata and branches, ownership authorization |
| 2.1 | Registration hardening and cross-project access regression |
| 3 | Separate database-backed worker, bounded source snapshots, Python/code, secret, dependency-pinning and Docker rules |
| 4 | OSV dependency checks for exact PyPI pins, advisory/CVE aliases, CVSS, fix candidates, explicit coverage |
| 5 | Transparent finding priority, branch posture, configurable fail-closed release gates, dependency inventory |
| 6 | Finding triage, audit, notification, human-approved remediation guidance, optional hosted AI |
| 7 | Responsive security dashboard, search and severity/status filters, CSV/JSON reports, offline synthetic demo |
| 8 | CI scan command, test workflow, Docker Compose application/worker/PostgreSQL template, local run script |

The scanner also flags selected private-key markers, Terraform and YAML privileged/public-network patterns, Docker root users, disabled TLS verification and explicit unsecured write operations / HTTP servers in JSON OpenAPI definitions. Static rules produce review candidates, not proof of exploitability.

## Architecture

```mermaid
flowchart LR
    UI[Browser dashboard] --> API[FastAPI + JWT/RBAC]
    API --> DB[(SQLite or PostgreSQL)]
    API --> GH[GitHub metadata]
    DB --> Worker[Polling scan worker]
    Worker --> Snapshot[Read-only GitHub commit archive]
    Snapshot --> Rules[Bounded static rules]
    Rules --> OSV[OSV API: declared PyPI pins]
    Rules --> DB
    OSV --> DB
    DB --> Policy[Priority and policy gate]
    Policy --> API
    API -. Explicit opt-in .-> AI[Optional hosted AI]
    API --> Report[JSON / CSV / inventory]
```

No repository source is executed or extracted to disk. The worker reads a bounded in-memory archive and transmits only package names/versions to OSV. Optional hosted AI receives only the category, severity and advisory-presence flag, never file contents or tokens. Rules work without an AI subscription; the AI branch is explicitly optional and may incur API charges.

## Validation

Refer to [VERIFICATION.md](VERIFICATION.md) for observed test results and [RUNBOOK.md](RUNBOOK.md) for operation and limits.

## Technical choices and boundaries

- Modular monolith, asynchronous-in-workflow database polling worker (one worker deployment) instead of Kubernetes/Celery complexity. The existing schema includes dormant tables reserved for future extensions; the operative features use findings, scan summary, policies, remediation, audit and notifications.
- Priority is a reproducible 0–100 triage value derived from an available published CVSS or a documented severity mapping; unmeasured business impact, reachability, exposure and exploitability are explicitly unknown. The branch posture is the highest active priority, not a prediction of breach probability. A manual "fixed" decision does not independently verify a fix; rescan to verify.
- Policy checks active findings at the selected threshold and blocks incomplete supported coverage by default. A passing gate is not proof of security.
- Current scanning is public GitHub and static Python / requirements.txt / selected configuration checks only. No private-repository worker credentials, full SAST/DAST, container image-layer CVEs, dependency resolution, complete transitive SBOM, multi-tenant collaboration, validated patch generation or autonomous patching.
- Hosted AI is optional; tests use mocked responses. Rule-based recommendations and human approvals work offline. No provider key included.
- Docker and PostgreSQL configuration supplied; production hosting, TLS reverse proxy, external identity, cross-process rate limiting, disaster recovery, larger scale and external security review remain outside this student MVP. Do not expose the development deployment to the internet.
- CI workflow generates a report without blocking by default so teams can calibrate false positives. Use the documented --enforce option for an enforcing gate.

## Security hardening update (Phase 9)

The release adds database-backed revocable sessions, one-time refresh tokens, case-insensitive email uniqueness, authentication throttling in a single API process, canonical repository deduplication, duplicate scan prevention, interrupted-job recovery, more static rules, stable occurrence fingerprints and explicit safety-limit coverage. Existing access tokens need a new sign-in. Private repositories remain unsupported, non-admin users remain owner-scoped, and scan findings remain review candidates. Re-run scans to use the new rules. See SECURITY_HARDENING.md for verification and upgrade guidance.

Historical Phase 1–4 documentation is retained under sentinelforge/ for traceability. Use this README and RUNBOOK for the final version.
