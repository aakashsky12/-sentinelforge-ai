import io
import tarfile
import uuid
from unittest.mock import patch
import pytest
from app.scanners.engine import analyze_snapshot
from app.workers.scan_worker import run_scan
from app.tests.test_scans import _setup_project_with_branch


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as tar:
        for name, text in files.items():
            data = text.encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    return out.getvalue()


def test_rules():
    findings, summary = analyze_snapshot(archive({'repo/main.py': 'password = "synthetic123"\neval(user_input)', 'repo/requirements.txt':'fastapi>=1', 'repo/Dockerfile':'FROM python:latest'}))
    assert {f['type'] for f in findings} == {'SECRET','CODE','DEPENDENCY','CONTAINER'}
    assert 'synthetic123' not in str(findings)
    assert summary['findings'] == 4


def test_traversal():
    with pytest.raises(ValueError):
        analyze_snapshot(archive({'repo/../bad':'hello'}))


def test_worker_success_and_isolation(client, db_session):
    headers, branch = _setup_project_with_branch(client,'worker@example.com')
    other, _ = _setup_project_with_branch(client,'other@example.com')
    scan = client.post('/api/v1/scans',json={'branch_id':branch['id']},headers=headers).json()
    sid = uuid.UUID(scan['id'])
    with patch('app.workers.scan_worker.download_snapshot',return_value=('a'*40,archive({'repo/a.py':'eval(x)'}))):
        assert run_scan(db_session,sid)
        assert not run_scan(db_session,sid)
    result = client.get('/api/v1/scans/'+str(sid),headers=headers).json()
    assert result['status'] == 'COMPLETED' and result['commit_sha'] == 'a'*40
    path = '/api/v1/scans/'+str(sid)+'/findings'
    assert len(client.get(path,headers=headers).json()) == 1
    assert client.get(path,headers=other).status_code == 404
    assert client.get(f"/api/v1/repositories/{branch['repository_id']}/branches",headers=headers).json()[0]['last_scanned_at']


def test_worker_failure(client,db_session):
    headers, branch = _setup_project_with_branch(client,'failure@example.com')
    scan = client.post('/api/v1/scans',json={'branch_id':branch['id']},headers=headers).json()
    with patch('app.workers.scan_worker.download_snapshot',side_effect=ValueError('private data')):
        assert run_scan(db_session,uuid.UUID(scan['id']))
    result = client.get('/api/v1/scans/'+scan['id'],headers=headers).json()
    assert result['status'] == 'FAILED' and 'private data' not in result['error_message']
