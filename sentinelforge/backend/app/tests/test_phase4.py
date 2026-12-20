"""Offline, deterministic OSV integration and API regression tests."""
import json
import uuid
from unittest.mock import patch

import httpx
import pytest

from app.scanners.engine import analyze_snapshot
from app.scanners.osv import OSV_URL, OSVClient, Pin, parse_pin, normalize_advisory
from app.tests.test_phase3 import archive
from app.tests.test_scans import _setup_project_with_branch
from app.workers.scan_worker import run_scan


def advisory(id_="GHSA-test-case-demo"):
    # Synthetic data. Never present this record as an actual advisory.
    return {
        "id": id_, "aliases": ["CVE-2099-12345"], "summary": "Synthetic advisory",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"name": "demo-pkg", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "0"}, {"fixed": "1.1"},
                {"introduced": "2.0"}, {"fixed": "2.1"},
            ]}],
        }, {
            "package": {"name": "other", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "0"}, {"fixed": "9.0"},
            ]}],
        }],
    }


def client_for(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("line,expected", [
    ("Demo_Pkg[extra]==1.0 # comment", Pin("demo-pkg", "1.0", False)),
    ('demo-pkg==1.0; python_version < "3.13"', Pin("demo-pkg", "1.0", True)),
    ("demo-pkg==1.0rc1", Pin("demo-pkg", "1.0rc1", False)),
    ("demo-pkg>=1", None), ("demo-pkg==1.*", None),
    ("demo-pkg @ https://example.org/archive.zip", None),
    ("demo-pkg==1.0 --hash=sha256:abcd", None),
    ("-r more.txt", None),
])
def test_parse_pin(line, expected):
    assert parse_pin(line) == expected


def test_multiple_findings_and_deduplicated_query():
    requests = []
    def handler(request):
        assert str(request.url) == OSV_URL
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"vulns": [advisory(), advisory("OSV-TEST-2")]})
    with client_for(handler) as http:
        findings, summary = analyze_snapshot(archive({
            "repo/requirements.txt": "Demo_Pkg[extra]==1.0\ndemo-pkg==1.0; python_version < '3.13'\nnotpinned>=2\n-r other.txt",
            "repo/src.py": "eval(x)",
        }), osv_client=http)
    assert requests == [{"package": {"ecosystem": "PyPI", "name": "demo-pkg"}, "version": "1.0"}]
    osv = [f for f in findings if f["advisory"]]
    assert len(osv) == 4 and len({f["fingerprint"] for f in osv}) == 4
    assert {f["severity"] for f in osv} == {"CRITICAL"}
    assert {f["advisory"]["cvss_score"] for f in osv} == {9.8}
    assert {tuple(f["advisory"]["fixed_versions"]) for f in osv} == {("1.1",)}
    assert {tuple(f["advisory"]["cve_ids"]) for f in osv} == {("CVE-2099-12345",)}
    assert len([f for f in osv if f["advisory"]["conditional"]]) == 2
    assert summary["vulnerability_intelligence"] == {
        "source": "OSV", "status": "COMPLETE", "pinned_entries": 2, "unique_pins": 1,
        "checked": 1, "incomplete": 0, "not_checked": 0, "advisory_findings": 4,
        "unresolved_entries": 1, "ignored_option_lines": 1,
    }


def test_no_advisory_is_checked_not_a_guarantee():
    with client_for(lambda r: httpx.Response(200, json={})) as http:
        findings, summary = analyze_snapshot(archive({"repo/requirements.txt": "demo-pkg==1.0"}), osv_client=http)
    assert not findings
    assert summary["vulnerability_intelligence"]["status"] == "COMPLETE"
    assert summary["vulnerability_intelligence"]["checked"] == 1


@pytest.mark.parametrize("response", [
    lambda r: httpx.Response(503),
    lambda r: httpx.Response(200, json={"vulns": None}),
    lambda r: httpx.Response(200, json={"error": "unexpected"}),
    lambda r: httpx.Response(200, content=b"not JSON"),
    lambda r: httpx.Response(200, json={"vulns": [{"id": "../bad"}]}),
])
def test_service_failure_is_explicit_and_other_rules_survive(response):
    with client_for(response) as http:
        findings, summary = analyze_snapshot(archive({
            "repo/requirements.txt": "demo-pkg==1.0", "repo/src.py": "eval(x)"
        }), osv_client=http)
    assert {f["type"] for f in findings} == {"CODE"}
    stats = summary["vulnerability_intelligence"]
    assert stats["status"] == "UNAVAILABLE" and stats["checked"] == 0 and stats["incomplete"] == 1


def test_timeout():
    def timeout(request):
        raise httpx.ReadTimeout("sensitive exception", request=request)
    with client_for(timeout) as http:
        result, complete = OSVClient(http).query(Pin("demo-pkg", "1.0", False))
    assert not result and not complete


def test_pagination_and_partial_results():
    def handler(request):
        body = json.loads(request.content)
        if body.get("page_token") == "next":
            return httpx.Response(503)
        return httpx.Response(200, json={"vulns": [advisory()], "next_page_token": "next"})
    with client_for(handler) as http:
        results, complete = OSVClient(http).query(Pin("demo-pkg", "1.0", False))
    assert len(results) == 1 and not complete


def test_pagination_complete_and_withdrawn_filtered():
    def handler(request):
        body = json.loads(request.content)
        if body.get("page_token"):
            return httpx.Response(200, json={"vulns": [advisory(), {**advisory("WITHDRAWN-1"), "withdrawn": "2025-01-01T00:00:00Z"}]})
        return httpx.Response(200, json={"next_page_token": "next"})
    with client_for(handler) as http:
        results, complete = OSVClient(http).query(Pin("demo-pkg", "1.0", False))
    assert complete and len(results) == 1


def test_unknown_severity_and_unrelated_fix_not_invented():
    item = advisory()
    item["severity"] = [{"type": "CVSS_V3", "score": "not valid"}]
    item["affected"] = item["affected"][1:]
    result = normalize_advisory(item, Pin("demo-pkg", "1.0", False))
    assert result["severity"] == "UNKNOWN" and result["cvss_score"] is None
    assert result["fixed_versions"] == []


def test_reported_severity_fallback():
    item = advisory()
    item.pop("severity")
    item["database_specific"] = {"severity": "MODERATE"}
    assert normalize_advisory(item, Pin("demo-pkg", "1.0", False))["severity"] == "MEDIUM"


def test_mixed_coverage():
    def handler(request):
        if json.loads(request.content)["package"]["name"] == "demo-pkg":
            return httpx.Response(200, json={"vulns": [advisory()]})
        return httpx.Response(429)
    with client_for(handler) as http:
        _, summary = analyze_snapshot(archive({"repo/requirements.txt": "demo-pkg==1.0\nother==1.0"}), osv_client=http)
    stats = summary["vulnerability_intelligence"]
    assert stats["status"] == "PARTIAL" and stats["checked"] == stats["incomplete"] == 1


def test_limit_and_deadline(monkeypatch):
    monkeypatch.setattr("app.scanners.osv.MAX_QUERIES", 1)
    with client_for(lambda r: httpx.Response(200, json={})) as http:
        _, summary = analyze_snapshot(archive({"repo/requirements.txt": "demo-pkg==1.0\nother==1.0"}), osv_client=http)
        assert OSVClient(http, budget_seconds=0).query(Pin("demo-pkg", "1.0", False)) == ([], False)
    stats = summary["vulnerability_intelligence"]
    assert stats["status"] == "PARTIAL" and stats["not_checked"] == 1


def test_worker_persists_advisory_api_and_access_control(client, db_session):
    owner, branch = _setup_project_with_branch(client, "osvowner@example.com")
    other, _ = _setup_project_with_branch(client, "osvother@example.com")
    scan = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=owner).json()
    data = archive({"repo/requirements.txt": "demo-pkg==1.0", "repo/a.py": "eval(x)"})
    with client_for(lambda r: httpx.Response(200, json={"vulns": [advisory()]})) as http:
        with patch("app.workers.scan_worker.download_snapshot", return_value=("a" * 40, data)), patch(
            "app.workers.scan_worker.analyze_snapshot", side_effect=lambda raw: analyze_snapshot(raw, osv_client=http)
        ):
            assert run_scan(db_session, uuid.UUID(scan["id"]))
    path = "/api/v1/scans/" + scan["id"]
    result = client.get(path, headers=owner).json()
    assert result["status"] == "COMPLETED"
    assert result["summary"]["vulnerability_intelligence"]["checked"] == 1
    findings = client.get(path + "/findings", headers=owner).json()
    dependency = next(f for f in findings if f["type"] == "DEPENDENCY")
    assert dependency["advisory"]["fixed_versions"] == ["1.1"]
    assert next(f for f in findings if f["type"] == "CODE")["advisory"] is None
    assert client.get(path + "/findings", headers=other).status_code == 404


def test_bearer_openapi_matches_json_login(client):
    security = client.get("/openapi.json").json()["components"]["securitySchemes"]
    assert security["HTTPBearer"]["scheme"] == "bearer"


def test_bad_proxy_is_unavailable_not_scan_failure(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "OSV_HTTPS_PROXY", "unsupported://localhost")
    findings, summary = analyze_snapshot(archive({"repo/requirements.txt": "demo-pkg==1.0"}))
    assert not findings
    assert summary["vulnerability_intelligence"]["status"] == "UNAVAILABLE"
    assert summary["vulnerability_intelligence"]["not_checked"] == 1


def test_response_size_limit(monkeypatch):
    monkeypatch.setattr("app.scanners.osv.MAX_RESPONSE", 10)
    with client_for(lambda r: httpx.Response(200, json={"vulns": [advisory()]})) as http:
        results, complete = OSVClient(http).query(Pin("demo-pkg", "1.0", False))
    assert not results and not complete


def test_repeated_page_token_is_incomplete():
    with client_for(lambda r: httpx.Response(200, json={"vulns": [advisory()], "next_page_token": "repeat"})) as http:
        results, complete = OSVClient(http).query(Pin("demo-pkg", "1.0", False))
    assert len(results) == 1 and not complete


def test_upgrade_legacy_sqlite_and_preserve_findings(tmp_path):
    import os
    import sqlite3
    import subprocess
    import sys
    from pathlib import Path

    database = tmp_path / "legacy.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{database.as_posix()}"}
    backend = Path(__file__).resolve().parents[2]

    def migrate(*args):
        subprocess.run([sys.executable, "-m", "alembic", *args], cwd=backend, env=env, check=True, capture_output=True)

    migrate("upgrade", "phase3_scan_fields")
    ids = [str(uuid.uuid4()) for _ in range(6)]
    user, project, repo, branch, scan, finding = ids
    with sqlite3.connect(database) as db:
        db.execute("PRAGMA foreign_keys=ON")
        role = db.execute("SELECT id FROM roles WHERE name='DEVELOPER'").fetchone()[0]
        now = "2025-01-01 00:00:00"
        db.execute("INSERT INTO users (id,email,full_name,password_hash,role_id,is_active,failed_login_attempts,created_at) VALUES (?,?,?,?,?,?,?,?)",
                   (user, "legacy@example.com", "Legacy", "test-only-not-a-hash", role, 1, 0, now))
        db.execute("INSERT INTO projects (id,name,owner_id,created_at) VALUES (?,?,?,?)", (project, "Legacy", user, now))
        db.execute("INSERT INTO repositories (id,project_id,provider,url,default_branch) VALUES (?,?,?,?,?)", (repo, project, "github", "https://github.com/octocat/Hello-World", "main"))
        db.execute("INSERT INTO branches (id,repository_id,name) VALUES (?,?,?)", (branch, repo, "main"))
        db.execute("INSERT INTO scans (id,branch_id,status,triggered_by,created_at) VALUES (?,?,?,?,?)", (scan, branch, "COMPLETED", user, now))
        db.execute("INSERT INTO findings (id,scan_id,type,title,severity,status,created_at,rule_id) VALUES (?,?,?,?,?,?,?,?)",
                   (finding, scan, "CODE", "Legacy finding", "HIGH", "OPEN", now, "PY001"))
        # Preserve old duplicates while preventing additional active jobs.
        duplicate_repo, pending, duplicate_scan = (str(uuid.uuid4()) for _ in range(3))
        db.execute("INSERT INTO repositories (id,project_id,provider,url,default_branch) VALUES (?,?,?,?,?)", (duplicate_repo, project, "github", "https://github.com/OCTOCAT/hello-world.git", "main"))
        for active in (pending,duplicate_scan):
            db.execute("INSERT INTO scans (id,branch_id,status,triggered_by,created_at) VALUES (?,?,?,?,?)", (active, branch, "PENDING", user, now))
    migrate("upgrade", "head")
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM repositories").fetchone()==(2,)
        assert db.execute("SELECT COUNT(*) FROM repositories WHERE canonical_key='octocat/hello-world'").fetchone()==(1,)
        assert db.execute("SELECT status,COUNT(*) FROM scans GROUP BY status ORDER BY status").fetchall()==[("COMPLETED",1),("FAILED",1),("PENDING",1)]
        assert db.execute("SELECT version_num FROM alembic_version").fetchone() == ("phase9_security",)
        assert db.execute("SELECT title,advisory FROM findings WHERE id=?", (finding,)).fetchone() == ("Legacy finding", None)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
