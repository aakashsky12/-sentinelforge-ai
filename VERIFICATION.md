# SentinelForge AI — release verification

Prepared 20 December 2026. This is the cumulative Phase 1–8 student MVP, based on the Phase 4 implementation. It is not an independently security-certified production system.

## Observed checks

| Check | Result |
|---|---|
| Final Python regression suite (Linux, Python 3.12.16, fresh environment with final pinned direct requirements) | 84 passed, 1 warning; repeated successfully (78.12 s on the final run). |
| Python package consistency | `pip check`: no broken requirements. |
| Fresh SQLite migration | All four revisions applied; `phase4_advisory (head)`. |
| CLI scan of a controlled, tracked source-code fixture | Static finding detected; enforcing gate BLOCK, exit code 2. Source did not execute. |
| Browser smoke test (headless Chromium) | Registration, sign-in/session, demo workspace, findings, remediation request/review, triage, CSV download, project creation, audit and narrow/mobile navigation verified. |
| Live public GitHub and OSV integration | Existing published SentinelForge Phase 3 repository connected; worker retrieved the commit, scanned it, persisted findings and generated coverage/readout. |
| JSON, CSV, dependency inventory and notification API | Exercised against the live repository scan. |
| JavaScript syntax | `node --check app/web/app.js` passed. |

The warning is a Starlette TestClient/httpx deprecation; it is not a failed assertion. The original Phase 4 baseline was 72 tests; the final suite adds 12 tests.

## Real scan evidence

The live end-to-end run examined the previously published GitHub main commit `ace64492798b0bd74cfb78dc4640d655d98787d5`, not the unpublished final release. It checked all 17 declared exact PyPI entries. The scan returned 71 findings, including 57 advisory finding records (not necessarily distinct CVEs); the release gate blocked. The final package subsequently updated the direct dependency versions and reran the regression suite. Static findings and advisory matches are review candidates, not independently confirmed exploitability.

A separate live OSV scan of the final pinned direct dependency list checked all 15/15 entries with COMPLETE coverage and returned two advisory records. These remain review items; this does not assess all transitive dependencies and is not a clean bill of health.

The intentionally synthetic offline demo is separate and is never evidence of a clean release.

## Not yet verified

- The latest Windows start script on the user's machine and Windows package installation (the previous Phase 4 was independently Windows-tested by the user).
- Running PostgreSQL/Docker Compose and remote GitHub Actions jobs; configuration is supplied.
- Optional hosted AI live provider requests; the AI integration is mock-tested and the key-free rule-based mode is tested.
- Public deployment, production hardening, an independent penetration test, full scanner ecosystem coverage, and all 30 original planning deliverables. This release covers the documented MVP, not those broader enterprise capabilities.
- The final package has not been pushed to the user's GitHub repository.

All included source runs locally without a hosted AI key. No live credentials, databases, or virtual environments are included in the release archive.

## Phase 9 hardening verification — 21 December 2026

This update supersedes the earlier test count and migration head above.

| Check | Observed result |
|---|---|
| Entire regression suite, Linux Python 3.12 | 125 passed, 1 Starlette deprecation warning (46.95 s). |
| Supplied review tests | Baseline: 7 passed, 30 failed. Adapted review cases and four additional regression cases now pass as part of the full suite; see SECURITY_HARDENING.md for intentional security-contract changes. |
| SQLite fresh migration | All five revisions applied; phase9_security (head). |
| Existing SQLite test database migration | 2 users, 4 projects, 3 repositories, 5 branches, 4 scans and 15 findings preserved; integrity check returned ok. |
| Legacy migration regression | Preserved old finding and duplicate historical repositories; retained one active scan per branch, retired surplus job and verified FK integrity. |
| Chromium browser smoke | Registration, demo, project and branch filters, finding severity filter, remediation review, triage, CSV export, project creation, audit, mobile navigation and logout passed. Old access token got HTTP 401 after logout. |
| JavaScript syntax | Passed. |

The previous Windows installation screenshot independently showed the updated dashboard loaded with six completed branch scans. No Windows machine was used to execute this hardening update. PostgreSQL/Docker runtime, remote CI and production hardening are still not verified. Live GitHub and OSV evidence from the original release is historical, not a rerun against this update.
