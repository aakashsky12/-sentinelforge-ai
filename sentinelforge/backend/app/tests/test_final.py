import io
import json
import uuid
from types import SimpleNamespace
from unittest.mock import patch
import pytest

from app.models.scan import Finding
from app.services.risk import evaluate_gate, priority
from app.scanners.engine import analyze_snapshot
from app.tests.test_phase3 import archive
from app.tests.test_scans import _setup_project_with_branch
from app.tests.conftest import login_user, register_user
from app.workers.scan_worker import run_scan


def auth(client, email="final@example.com", role="DEVELOPER"):
    assert register_user(client,email=email,role=role).status_code == 201
    token = login_user(client,email=email).json()["access_token"]
    return {"Authorization":"Bearer "+token}


def demo(client, headers):
    r = client.post("/api/v1/demo",headers=headers)
    assert r.status_code==201, r.text
    return r.json()


def report(client, headers, sid):
    r=client.get(f"/api/v1/scans/{sid}/report",headers=headers)
    assert r.status_code==200, r.text
    return r.json()


def test_dashboard_and_headers(client):
    r=client.get("/")
    assert r.status_code==200 and "SentinelForge" in r.text
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert client.get("/assets/app.js").status_code==200
    assert client.get("/api/v1/workspace").status_code==401


def test_demo_posture_and_gate(client):
    headers=auth(client)
    d=demo(client,headers)
    assert demo(client,headers)["project_id"]==d["project_id"]
    w=client.get("/api/v1/workspace",headers=headers).json()
    assert len(w["projects"])==1 and w["posture"]["active"]==7
    assert w["posture"]["priority"]==98
    r=report(client,headers,d["scan_id"])
    assert r["coverage"]["demo"] is True and r["gate"]["decision"]=="BLOCK"
    assert "Synthetic demo evidence" in " ".join(r["gate"]["reasons"])
    branch=w["projects"][0]["repositories"][0]["branches"][0]["id"]
    assert client.post("/api/v1/scans",json={"branch_id":branch},headers=headers).status_code==400


def test_cross_user_isolation(client):
    a=auth(client,"a-final@example.com")
    b=auth(client,"b-final@example.com")
    d=demo(client,a)
    f=report(client,a,d["scan_id"])["findings"][0]["id"]
    assert client.get("/api/v1/workspace",headers=b).json()["projects"]==[]
    for suffix in ("/report","/report.csv","/posture","/gate","/sbom"):
        assert client.get("/api/v1/scans/"+d["scan_id"]+suffix,headers=b).status_code==404
    assert client.patch("/api/v1/findings/"+f,json={"status":"FIXED","reason":"test fix"},headers=b).status_code==404
    assert client.get("/api/v1/findings/"+f+"/suggestions",headers=b).status_code==404
    assert client.post("/api/v1/findings/"+f+"/suggestions",json={},headers=b).status_code==404
    assert client.put("/api/v1/projects/"+d["project_id"]+"/policy",json={},headers=b).status_code==404


def test_triage_remediation_reporting(client):
    headers=auth(client)
    d=demo(client,headers)
    sid=d["scan_id"]
    findings=report(client,headers,sid)["findings"]
    f=next(x for x in findings if x["type"]=="DEPENDENCY" and x["advisory"])
    url="/api/v1/findings/"+f["id"]
    r=client.patch(url,json={"status":"ACKNOWLEDGED","reason":"Review opened"},headers=headers)
    assert r.status_code==200 and r.json()["status"]=="ACKNOWLEDGED"
    suggested=client.post(url+"/suggestions",json={"use_ai":False},headers=headers)
    assert suggested.status_code==201 and suggested.json()["content"]["mode"]=="rules"
    sug=suggested.json()["id"]
    assert client.get(url+"/suggestions",headers=headers).json()[0]["id"]==sug
    review=client.patch("/api/v1/suggestions/"+sug,json={"decision":"approved"},headers=headers)
    assert review.status_code==200 and review.json()["status"]=="approved"
    assert client.patch("/api/v1/suggestions/"+sug,json={"decision":"rejected"},headers=headers).status_code==409
    assert report(client,headers,sid)["posture"]["active"]==7  # approval does not fix code
    assert client.patch(url,json={"status":"FIXED","reason":"Manually tested update"},headers=headers).status_code==200
    assert report(client,headers,sid)["posture"]["active"]==6
    assert "Severity,Category" in client.get(f"/api/v1/scans/{sid}/report.csv",headers=headers).text
    assert client.get(f"/api/v1/scans/{sid}/sbom",headers=headers).json()["components"][0]["name"]=="example-library"
    actions=[r["action"] for r in client.get("/api/v1/audit",headers=headers).json()]
    assert {"finding.triage","remediation.propose","remediation.review"}<=set(actions)


def test_rule_gate_fail_closed():
    f=SimpleNamespace(id=uuid.uuid4(),status="OPEN",severity="HIGH",advisory=None)
    s=SimpleNamespace(status="COMPLETED",summary={"vulnerability_intelligence":{"status":"COMPLETE"}})
    assert evaluate_gate(s,[f])["decision"]=="BLOCK"
    f.status="FIXED"
    assert evaluate_gate(s,[f])["decision"]=="PASS"
    s.summary["vulnerability_intelligence"]["status"]="PARTIAL"
    assert evaluate_gate(s,[f])["decision"]=="BLOCK"
    s.status="RUNNING"
    assert evaluate_gate(s,[])["decision"]=="BLOCK"


def test_unknown_priority_and_gate():
    f=SimpleNamespace(id=uuid.uuid4(),status="OPEN",severity="UNKNOWN",advisory=None)
    s=SimpleNamespace(status="COMPLETED",summary={"vulnerability_intelligence":{"status":"COMPLETE"}})
    assert priority(f)["confidence"]=="unrated"
    assert evaluate_gate(s,[f])["decision"]=="BLOCK"


def test_policy_and_roles(client):
    a=auth(client)
    d=demo(client,a)
    assert client.put("/api/v1/projects/"+d["project_id"]+"/policy",json={"min_severity":"CRITICAL","require_complete_intelligence":False},headers=a).status_code==200
    assert report(client,a,d["scan_id"])["gate"]["policy"]["min_severity"]=="CRITICAL"
    manager=auth(client,"pm-final@example.com","PROJECT_MANAGER")
    assert client.post("/api/v1/demo",headers=manager).status_code==403
    assert client.get("/api/v1/workspace",headers=manager).status_code==200
    admin=auth(client,"admin-final@example.com","ADMIN")
    user=client.get("/api/v1/auth/me",headers=a).json()["id"]
    assert client.patch(f"/api/v1/users/{user}/role",json={"role":"PROJECT_MANAGER"},headers=a).status_code==403
    assert client.patch(f"/api/v1/users/{user}/role",json={"role":"PROJECT_MANAGER"},headers=admin).status_code==200
    assert client.post("/api/v1/demo",headers=a).status_code==403


def test_extended_rules_and_redaction():
    data=archive({"repo/workload.yaml":"privileged: true","repo/main.tf":'cidr_blocks = ["0.0.0.0/0"]',
                  "repo/Dockerfile":"FROM python:3.12\nUSER root","repo/openapi.json":'{"openapi":"3.0.0","paths":{"/x":{"post":{"security":[]}}},"servers":[{"url":"http://example.invalid"}]}',
                  "repo/secret.txt":"-----BEGIN PRIVATE KEY-----\nFAKE-SECRET-CONTENT",
                  "repo/client.py":"requests.get(url, verify=False)"})
    findings,summary=analyze_snapshot(data)
    assert {"IAC001","IAC002","DOCKER002","API001","API002","SECRET002","PY003"}<=set(f["rule_id"] for f in findings)
    assert "FAKE-SECRET-CONTENT" not in str(findings)
    assert summary["package_inventory"]==[]


def test_inventory_and_worker_notifications(client,db_session):
    headers, branch=_setup_project_with_branch(client,"worker-final@example.com")
    sid=client.post("/api/v1/scans",json={"branch_id":branch["id"]},headers=headers).json()["id"]
    with patch("app.workers.scan_worker.download_snapshot",return_value=("a"*40,archive({"repo/main.py":"eval(x)"}))):
        assert run_scan(db_session,uuid.UUID(sid))
    assert report(client,headers,sid)["posture"]["active"]==1
    r=client.get("/api/v1/notifications",headers=headers).json()
    assert len(r)==1 and r[0]["is_read"] is False
    assert client.patch("/api/v1/notifications/"+r[0]["id"]+"/read",headers=headers).status_code==200


def test_ai_opt_in_fallback(client,monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings,"OPENAI_API_KEY",None)
    headers=auth(client)
    d=demo(client,headers)
    fid=report(client,headers,d["scan_id"])["findings"][0]["id"]
    out=client.post("/api/v1/findings/"+fid+"/suggestions",json={"use_ai":True},headers=headers).json()
    assert out["content"]["ai_status"]=="not_configured" and out["content"]["mode"]=="rules"


def test_ai_sends_only_allowed_metadata(monkeypatch):
    from app.core.config import settings
    from app.services.remediation import recommendation
    monkeypatch.setattr(settings,"OPENAI_API_KEY","fake-test")
    monkeypatch.setattr(settings,"OPENAI_MODEL","mock-model")
    finding=SimpleNamespace(type="CODE",severity="HIGH",advisory=None,title="SECRET-VALUE",file_path="private.txt")
    class Response:
        def raise_for_status(self): pass
        def json(self): return {"output":[{"type":"message","content":[{"type":"output_text","text":"Review and test."}]}]}
    with patch("app.services.remediation.httpx.Client") as http:
        http.return_value.__enter__.return_value.post.return_value=Response()
        result=recommendation(finding,True)
        request=http.return_value.__enter__.return_value.post.call_args.kwargs["json"]
    assert json.loads(request["input"])=={"category":"CODE","severity":"HIGH","known_advisory":False}
    assert result["mode"]=="ai-assisted" and "SECRET-VALUE" not in str(request)


def test_csv_formula_escape():
    from app.api.routes.platform import csv_cell
    assert csv_cell("=1+1")=="'=1+1"
    assert csv_cell("   +cmd")=="'   +cmd"
    assert csv_cell(0)=="0"
