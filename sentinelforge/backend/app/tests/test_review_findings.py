"""
Review-driven tests for SentinelForge AI.

Adapted from the supplied review. The private-repository, owner-only access,
and bounded scanning tests enforce the documented security policy.
Run:  python -m pytest app/tests/test_review_findings.py -v
"""
import io
import tarfile
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.core.config import Settings
from app.models.user import User
from app.scanners.engine import analyze_snapshot
from app.tests.conftest import login_user, register_user
from app.tests.test_scans import _auth_header, _setup_project_with_branch


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            m = tarfile.TarInfo(name)
            m.size = len(data)
            tar.addfile(m, io.BytesIO(data))
    return out.getvalue()


def scan_result(files):
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200,json={}))) as mock:
        return analyze_snapshot(archive(files),osv_client=mock)

def scan(files):
    return scan_result(files)[0]


# ───────────────────────── Scanner: false negatives ─────────────────────────
@pytest.mark.parametrize("line", [
    'SECRET_KEY = "abcdefghijk123456"',
    'JWT_SECRET_KEY = "abcdefghijk123456"',
    'db_password = "hunter2hunter2"',
    'AWS_SECRET_ACCESS_KEY = "abcdefghijk123456"',
    'GITHUB_TOKEN = "ghp_abcdefghijklmnop"',
    'MY_API_KEY = "abcdefghijk123456"',
])
def test_scanner_detects_common_secret_variable_names(line):
    assert any(f["type"] == "SECRET" for f in scan({"r/a.py": line})), f"missed: {line}"


def test_scanner_detects_unquoted_env_file_secret():
    assert scan({"r/.env": "DB_PASSWORD=supersecretvalue123"})


def test_scanner_detects_dockerfile_without_tag():
    assert any(f["rule_id"] == "DOCKER001" for f in scan({"r/Dockerfile": "FROM python"}))


def test_scanner_covers_dockerfile_variants():
    assert scan({"r/Dockerfile.prod": "FROM python:latest"})


def test_scanner_flags_dangerous_python_beyond_eval_exec():
    code = "import pickle, os\npickle.loads(x)\nos.system(cmd)\n"
    assert scan({"r/a.py": code}), "pickle.loads / os.system produce no finding"


# ───────────────────────── Scanner: false positives ─────────────────────────
def test_pinned_requirement_with_extras_is_not_flagged():
    # The project's own requirements.txt contains `uvicorn[standard]==0.30.6`
    findings, summary = scan_result({"r/requirements.txt": "uvicorn[standard]==0.30.6"})
    assert not findings
    assert summary["vulnerability_intelligence"]["checked"] == 1


def test_pinned_requirement_with_env_marker_is_not_flagged():
    findings, summary = scan_result({"r/requirements.txt": 'pywin32==306 ; sys_platform == "win32"'})
    assert not findings
    assert summary["vulnerability_intelligence"]["checked"] == 1


def test_scanner_does_not_flag_dockerfile_name_substring():
    assert not scan({"r/Dockerfile": "FROM python:3.12-slim"})


# ───────────────────────── Scanner: robustness ─────────────────────────
def test_over_1000_findings_does_not_discard_whole_scan():
    body = "\n".join(f'password = "abcdefgh{i}"' for i in range(1200))
    findings, summary = scan_result({"r/a.py": body})
    assert len(findings) == 1000 and summary["findings_truncated"]
    assert_partial_gate_blocks(summary)


def test_repo_with_over_5000_members_still_scans():
    files = {f"r/f{i}.txt": "x" for i in range(5100)}
    _, summary = scan_result(files)
    assert summary["archive_truncated"]
    assert_partial_gate_blocks(summary)

def assert_partial_gate_blocks(summary):
    from types import SimpleNamespace
    from app.services.risk import evaluate_gate
    assert evaluate_gate(SimpleNamespace(status="COMPLETED",summary=summary), [], {"min_severity":"CRITICAL","require_complete_intelligence":False})["decision"] == "BLOCK"


def test_fingerprints_are_unique_per_finding():
    findings = scan({"r/a.py": "eval(a); eval(b)"})
    prints = [f["fingerprint"] for f in findings]
    assert len(prints) == len(set(prints)), "two findings on one line share a fingerprint"


def test_fingerprint_stable_when_line_numbers_shift():
    a = scan({"r/a.py": 'password = "abcdefgh1"'})[0]["fingerprint"]
    b = scan({"r/a.py": '\n\n# comment\npassword = "abcdefgh1"'})[0]["fingerprint"]
    assert a == b, "fingerprint includes line number, so dedupe breaks on any edit above it"


# ───────────────────────── Auth ─────────────────────────
def test_email_is_case_insensitive_on_register(client):
    assert register_user(client, email="Alice@example.com").status_code == 201
    assert register_user(client, email="alice@example.com").status_code == 400


def test_logout_invalidates_refresh_token(client):
    register_user(client, email="lo@example.com")
    tokens = login_user(client, email="lo@example.com").json()
    h = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.post("/api/v1/auth/logout", headers=h).status_code == 204
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401, "refresh token still works after logout"


def test_refresh_token_is_single_use(client):
    register_user(client, email="rt@example.com")
    tokens = login_user(client, email="rt@example.com").json()
    first = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert first.status_code == 200
    second = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert second.status_code == 401, "refresh token replay accepted (no rotation)"


def test_refresh_respects_account_lockout(client):
    register_user(client, email="rl@example.com")
    tokens = login_user(client, email="rl@example.com").json()
    u = client.test_db.query(User).filter_by(email="rl@example.com").one()
    u.locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
    client.test_db.commit()
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code != 200


def test_lockout_counter_resets_after_lock_expires(client):
    register_user(client, email="lk@example.com")
    for _ in range(5):
        login_user(client, email="lk@example.com", password="WrongPass123")
    u = client.test_db.query(User).filter_by(email="lk@example.com").one()
    u.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)  # lock expired
    client.test_db.commit()
    login_user(client, email="lk@example.com", password="WrongPass123")  # ONE typo
    client.test_db.refresh(u)
    locked = u.locked_until is not None and (
        u.locked_until.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc))
    assert not locked, "a single typo after lock expiry re-locks the account for another 15 min"


def test_login_response_does_not_reveal_account_state(client):
    """423 / 403 are only returned for accounts that exist -> account enumeration."""
    register_user(client, email="enum@example.com")
    for _ in range(5):
        login_user(client, email="enum@example.com", password="WrongPass123")
    locked = login_user(client, email="enum@example.com", password="WrongPass123")
    ghost = login_user(client, email="ghost@example.com", password="WrongPass123")
    assert locked.status_code == ghost.status_code


def test_failed_login_for_unknown_email_is_audited(client):
    from app.models.audit import AuditLog
    login_user(client, email="nobody@example.com", password="WrongPass123")
    assert client.test_db.query(AuditLog).filter_by(action="user.login_failed").count() == 1


def test_register_race_returns_400_not_500(client):
    """Simulate losing the uniqueness race: the pre-check passes, INSERT collides."""
    register_user(client, email="race@example.com")
    from sqlalchemy.orm import Query
    real_first = Query.first
    calls = {"n": 0}

    def fake_first(self):
        calls["n"] += 1
        return None if calls["n"] == 1 else real_first(self)

    with patch.object(Query, "first", fake_first):
        try:
            r = register_user(client, email="race@example.com")
            assert r.status_code in (400, 409)
        except Exception as exc:  # TestClient re-raises server errors
            pytest.fail(f"unhandled {type(exc).__name__} -> HTTP 500 on duplicate-email race")


# ───────────────────────── Config ─────────────────────────
def test_placeholder_jwt_secret_rejected_even_in_development(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("JWT_SECRET_KEY", "CHANGE_ME_TO_A_LONG_RANDOM_VALUE")
    with pytest.raises(Exception):
        Settings(_env_file=None)


def test_rate_limit_setting_is_actually_enforced(client, monkeypatch):
    """RATE_LIMIT_PER_MINUTE exists in config/.env but nothing uses it."""
    monkeypatch.setattr("app.api.routes.auth.verify_password",lambda *args: False)
    from app.core.config import settings
    monkeypatch.setattr(settings,"RATE_LIMIT_PER_MINUTE",10)
    for i in range(10):
        assert login_user(client,email=f"x{i}@example.com").status_code == 401
    result=login_user(client,email="x10@example.com")
    assert result.status_code == 429 and int(result.headers["Retry-After"]) > 0


# ───────────────────────── GitHub integration / repositories ─────────────────────────
def _resp(status, url="https://api.github.com/x"):
    return httpx.Response(status, request=httpx.Request("GET", url), json={})


def test_github_rate_limit_on_branches_is_handled():
    from app.integrations import github

    async def go():
        with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=_resp(403))):
            await github.fetch_branches("o", "r")

    import asyncio
    with pytest.raises(github.RepositoryNotAccessible):  # currently: httpx.HTTPStatusError
        asyncio.run(go())


def test_github_bad_token_401_is_handled():
    from app.integrations import github
    import asyncio

    async def go():
        with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=_resp(401))):
            await github.fetch_repository_metadata("o", "r", "badtoken")

    with pytest.raises(github.RepositoryNotAccessible):
        asyncio.run(go())


def test_github_network_error_is_handled():
    from app.integrations import github
    import asyncio

    async def go():
        with patch("httpx.AsyncClient.get", new=AsyncMock(side_effect=httpx.ConnectTimeout("t"))):
            await github.fetch_repository_metadata("o", "r")

    with pytest.raises(github.RepositoryNotAccessible):
        asyncio.run(go())


def test_private_repository_rejected_and_public_sync_allowed(client):
    headers, branch = _setup_project_with_branch(client, "sync@example.com")
    project = client.get("/api/v1/projects",headers=headers).json()[0]
    with patch("app.api.routes.repositories.github.fetch_repository_metadata",new=AsyncMock(return_value={"default_branch":"main","private":True})):
        r=client.post(f"/api/v1/projects/{project['id']}/repositories",json={"url":"https://github.com/octocat/private-test","access_token":"fake-token"},headers=headers)
    assert r.status_code == 400
    assert len(client.get(f"/api/v1/projects/{project['id']}/repositories",headers=headers).json())==1
    with patch("app.api.routes.repositories.github.fetch_branches",new=AsyncMock(return_value=[{"name":"main"},{"name":"dev"}])):
        r=client.post(f"/api/v1/repositories/{branch['repository_id']}/sync",headers=headers)
    assert r.status_code == 200

def test_same_repository_cannot_be_connected_twice(client):
    headers, branch = _setup_project_with_branch(client, "dup@example.com")
    projects = client.get("/api/v1/projects", headers=headers).json()
    with (
        patch("app.api.routes.repositories.github.fetch_repository_metadata", new_callable=AsyncMock,
              return_value={"default_branch": "main"}),
        patch("app.api.routes.repositories.github.fetch_branches", new_callable=AsyncMock,
              return_value=[{"name": "main"}]),
    ):
        r = client.post(f"/api/v1/projects/{projects[0]['id']}/repositories",
                        json={"url": "https://github.com/OCTOCAT/hello-world.git"}, headers=headers)
    assert r.status_code in (400, 409)


def test_repository_url_substring_validation_is_strict(client):
    register_user(client, email="url@example.com")
    h = _auth_header(client, "url@example.com")
    p = client.post("/api/v1/projects", json={"name": "p"}, headers=h).json()
    r = client.post(f"/api/v1/projects/{p['id']}/repositories",
                    json={"url": "https://evil.com/github.com/a/b"}, headers=h)
    assert r.status_code == 400  # (passes: parse_github_url catches it later) — regression guard


# ───────────────────────── Scans / worker ─────────────────────────
def test_cannot_queue_unbounded_duplicate_pending_scans(client):
    headers, branch = _setup_project_with_branch(client, "flood@example.com")
    codes = [client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers).status_code
             for _ in range(25)]
    assert codes == [201]+[409]*24, "25 identical PENDING scans queued for one branch (GitHub rate-limit DoS)"


def test_stuck_running_scans_are_recovered(client, db_session):
    """A worker killed mid-scan leaves status=RUNNING forever; nothing re-queues it."""
    import app.workers.scan_worker as w
    from app.models.scan import Scan
    h, branch = _setup_project_with_branch(client,"stale@example.com")
    first=client.post("/api/v1/scans",json={"branch_id":branch["id"]},headers=h).json()
    obj=db_session.get(Scan,uuid.UUID(first["id"]))
    obj.status="RUNNING"
    obj.started_at=datetime.now(timezone.utc)-timedelta(minutes=21)
    db_session.commit()
    assert w.recover_stale_scans(db_session)==1
    assert client.get(f"/api/v1/scans/{first['id']}",headers=h).json()["status"]=="FAILED"
    assert client.post("/api/v1/scans",json={"branch_id":branch["id"]},headers=h).status_code==201


def test_findings_are_ordered_by_severity(client, db_session):
    from app.workers.scan_worker import run_scan
    headers, branch = _setup_project_with_branch(client, "ord@example.com")
    s = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers).json()
    body = "import subprocess\n" + "subprocess.run(x, shell=True)\n" * 15 + "eval(y)\n" * 15  # MEDIUM x15, HIGH x15
    files = {"r/a.py": body}
    with patch("app.workers.scan_worker.download_snapshot", return_value=("a" * 40, archive(files))):
        from app.workers.scan_worker import run_scan
        run_scan(db_session, uuid.UUID(s["id"]))
    sev = [f["severity"] for f in client.get(f"/api/v1/scans/{s['id']}/findings", headers=headers).json()]
    assert sev == sorted(sev, key=["CRITICAL", "HIGH", "MEDIUM", "LOW"].index), f"unordered: {sev}"


def test_project_manager_role_has_some_read_access(client):
    """README: managers 'get read access to posture/dashboards' - but every list is owner-only."""
    register_user(client, email="dev@example.com")
    dh = _auth_header(client, "dev@example.com")
    client.post("/api/v1/projects", json={"name": "Team Project"}, headers=dh)
    register_user(client, email="pm@example.com", role="PROJECT_MANAGER")
    ph = _auth_header(client, "pm@example.com")
    assert client.get("/api/v1/projects",headers=ph).json()==[]
    from app.models.project import Project
    db=client.test_db
    db.query(Project).one().owner_id=db.query(User).filter_by(email="pm@example.com").one().id
    db.commit()
    assert len(client.get("/api/v1/projects",headers=ph).json())==1
    assert client.post("/api/v1/projects",json={"name":"Not allowed"},headers=ph).status_code==403

def test_logout_revokes_only_current_session(client):
    register_user(client,email="sessions@example.com")
    first=login_user(client,email="sessions@example.com").json()
    second=login_user(client,email="sessions@example.com").json()
    h=lambda t: {"Authorization": "Bearer "+t["access_token"]}
    assert client.get("/api/v1/auth/me",headers=h(first)).status_code==200
    assert client.post("/api/v1/auth/logout",headers=h(first)).status_code==204
    assert client.get("/api/v1/auth/me",headers=h(first)).status_code==401
    assert client.get("/api/v1/auth/me",headers=h(second)).status_code==200


def test_email_case_insensitive_login(client):
    assert register_user(client,email="Case@example.com").status_code==201
    assert login_user(client,email="CASE@example.com").status_code==200


def test_docker_stage_alias_and_registry():
    findings=scan({"r/Dockerfile.prod":"FROM python AS python\nFROM python AS build\nFROM registry:5000/image:3 AS final\nFROM scratch"})
    assert [f["line_number"] for f in findings if f["rule_id"]=="DOCKER001"]==[1]


def test_secret_not_retained():
    secret="invented-test-secret-123"
    findings=scan({"r/.env":"DB_PASSWORD="+secret})
    assert findings and secret not in str(findings)
