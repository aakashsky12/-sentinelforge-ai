# Phase 4 — Vulnerability Intelligence (PyPI MVP)

SentinelForge now adds known-vulnerability checks to the Phase 3 static security scanner. It checks explicitly pinned Python packages against [OSV](https://google.github.io/osv.dev/post-v1-query/) without executing repository code. Findings are stored in the database and exposed through the existing authenticated findings endpoint. No paid API key is required.

## What changed

- Recognizes exact PEP 508 pins in files named `requirements.txt` (including extras, comments, and conditional declarations).
- Checks distinct normalized PyPI package/version pairs once per scan.
- Uses the OSV query service with bounded pagination, request timeout, per-scan budget and response size.
- Creates dependency findings with structured `advisory` metadata: OSV ID, aliases, CVEs, package/version, conditional flag, severity, published CVSS base score/vector (when available), affected-range fixed version candidates and advisory URL.
- Uses the maximum valid published CVSS base score, or a reported severity label when available. Unrated records are UNKNOWN, not automatically LOW. CVSS v2 has no CRITICAL band.
- Filters withdrawn advisories. Advisory IDs are distinct; records sharing an alias are not necessarily separate underlying vulnerabilities.
- Stores advisory metadata in a nullable portable JSON column. Existing findings and API clients remain compatible.
- Maintains authentication, project isolation, static rules and background worker.

## Windows: update the existing Git working copy

The ZIP includes the full cumulative source for phases 1–4. No virtual environment, live database, real .env or Git metadata is included. Do not delete your existing Git folder. First close the API and worker with Ctrl+C, then check that the working tree is clean. Back up your database and existing .env files locally.

Extract the ZIP into a new folder (e.g. `SentinelForge_Phase4`). From your existing Git repository root (the folder historically named `sentinelforge_phase2`), check:

```powershell
git branch --show-current
git status --short
```

You should be on `phase4-vulnerability-intelligence`. If the branch does not exist, create it from the latest clean main before applying the update. Copy only the new release source, including README.md and the two .gitignore files, into that working copy with the same directory structure. Do not overwrite .env or database files. Review `git status --short` and `git diff --stat`.

From the existing Git root:

```powershell
cd .\sentinelforge\backend
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest app/tests/ -q
```

If venv already exists with Python 3.11, activate it instead of recreating it. If .env is missing, copy .env.example to .env; set a unique random JWT_SECRET_KEY locally (never paste it into chat). Keep your existing DATABASE_URL if you want to retain data. Rotate any previously disclosed JWT secret before sharing or deploying the app.

```powershell
python -m alembic upgrade head
python -m uvicorn app.main:app
```

In a second PowerShell terminal, navigate to the same backend directory, activate the same virtual environment and run:

```powershell
python -m app.workers.scan_worker
```

Open http://127.0.0.1:8000/docs, register or log in, authorize with the access token alone (no "Bearer " prefix), create a project, connect a public GitHub repository, select a branch and trigger a scan. Poll `GET /api/v1/scans/{scan_id}`. When it completes, view `GET /api/v1/scans/{scan_id}/findings`; dependency advisories have `rule_id: OSV001`.

## Coverage and limitations

The scan summary has a `vulnerability_intelligence` object. Interpret its status independently from the scan's COMPLETED status:

| Status | Meaning |
|---|---|
| COMPLETE | All distinct eligible package/version lookups completed. |
| PARTIAL | Some lookups were incomplete or not checked; completed/returned records are preserved. |
| UNAVAILABLE | No complete lookup or advisory result was obtained. |
| NOT_APPLICABLE | No eligible exact PyPI pins were found. |

Counters: pinned entries, unique pins, checked, incomplete, not checked, unresolved entries, ignored pip option lines, advisory findings. COMPLETE means only the eligible lookups completed, not that the whole repository or dependency tree is safe. Unresolved entries and unsupported pip options are not looked up. Relative include files, hash continuations, private package indices, direct URLs, wildcard pins, ranges and dependencies outside requirements.txt are not resolved. Markers are recorded but not evaluated for the runtime environment. Do not assume all reported versions are installed; transitive dependencies, other package ecosystems, container CVEs and reachability analysis are future work.

Fixed version values are affected-range boundaries from the advisory and are **candidates for this advisory only**, not universal upgrade recommendations. Review the source, test compatibility and rescan. No patch is applied automatically.

The OSV service receives only normalized package names, versions and pagination tokens, not repository source, GitHub credentials or repository URL. Public GitHub scan scope is unchanged; only scan repositories you are authorized to inspect. In networks requiring a proxy, optionally configure OSV_HTTPS_PROXY and, when necessary, OSV_CA_BUNDLE in .env. Leave them unset for normal direct HTTPS. Do not disable TLS verification. A maximum of 50 unique lookups, three response pages per lookup, 2 MiB decoded per page and a 45-second target network budget apply; individual requests use a timeout up to eight seconds. The inherited 1,000-finding limit still fails an oversized scan. No-responses and limits must not be interpreted as absence of vulnerabilities. Existing snapshot/worker limitations also apply.

## Verification

- Python 3.12 Linux, fresh isolated venv, all exact direct requirements installed (including packaging 24.2 and cvss 3.6).
- 72 tests passed; 1 Starlette/AnyIO deprecation warning. The 28 new test cases cover parsing, extras, conditional pins, deduplication, CVSS, matching fix ranges, missing severity, pagination, withdrawn entries, timeouts, response/lookup limits, failure handling, worker persistence, API isolation, Swagger bearer scheme, and migration from a populated Phase 3 database.
- Live OSV test: a synthetic tar snapshot declaring `django==2.2.0` returned 81 advisory records, COMPLETE, one unique pin checked. A sample record had CVE-2022-28346, CVSS 9.8 and fixed boundary 2.2.28. Live data can change; this old version was **not installed or executed**. The workspace required its configured TLS-verified proxy; direct network access was unavailable.
- Fresh database migrations through Phase 3 and then Phase 4 with a legacy finding passed; the legacy finding remained intact and its new advisory field was null.
- Not re-tested on Windows/Python 3.11, PostgreSQL, Docker or with a new full live GitHub download in Phase 4. Phase 3 live GitHub scanning was previously verified on the user's Windows machine. The project's historical dependency pins and other known limitations mean it is a development MVP, not production-ready.

Official references: [OSV query API](https://google.github.io/osv.dev/post-v1-query/), [OSV schema](https://ossf.github.io/osv-schema/).

Next phase recommendation: explainable risk prioritization — combine advisory severity, source type and scan coverage before adding AI-generated remediation.
