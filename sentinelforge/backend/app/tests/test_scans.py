from unittest.mock import AsyncMock, patch

from app.tests.conftest import login_user, register_user

FAKE_REPO_METADATA = {"default_branch": "main", "full_name": "octocat/Hello-World"}
FAKE_BRANCHES = [{"name": "main"}]


def _auth_header(client, email, password="ValidPass123"):
    tokens = login_user(client, email=email, password=password).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _setup_project_with_branch(client, email):
    with (
        patch("app.api.routes.repositories.github.fetch_repository_metadata", new_callable=AsyncMock) as mock_metadata,
        patch("app.api.routes.repositories.github.fetch_branches", new_callable=AsyncMock) as mock_branches,
    ):
        mock_metadata.return_value = FAKE_REPO_METADATA
        mock_branches.return_value = FAKE_BRANCHES

        register_user(client, email=email, role="DEVELOPER")
        headers = _auth_header(client, email)
        project = client.post("/api/v1/projects", json={"name": "Scan Test Project"}, headers=headers).json()
        repo = client.post(
            f"/api/v1/projects/{project['id']}/repositories",
            json={"url": "https://github.com/octocat/Hello-World"},
            headers=headers,
        ).json()
        branch = client.get(f"/api/v1/repositories/{repo['id']}/branches", headers=headers).json()[0]
        return headers, branch


def test_trigger_scan_creates_pending_scan(client):
    headers, branch = _setup_project_with_branch(client, "scandev@example.com")

    response = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers)
    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "PENDING"
    assert body["branch_id"] == branch["id"]


def test_trigger_scan_does_not_update_branch_last_scanned_at(client):
    headers, branch = _setup_project_with_branch(client, "scandev2@example.com")
    assert branch["last_scanned_at"] is None

    client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers)

    updated = client.get(f"/api/v1/repositories/{branch['repository_id']}/branches", headers=headers).json()[0]
    assert updated["last_scanned_at"] is None


def test_list_scans_filtered_by_branch(client):
    headers, branch = _setup_project_with_branch(client, "scandev3@example.com")

    import uuid
    from app.models.scan import Scan
    first = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers)
    assert first.status_code == 201
    client.test_db.get(Scan,uuid.UUID(first.json()["id"])).status = "COMPLETED"
    client.test_db.commit()
    assert client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=headers).status_code == 201

    response = client.get(f"/api/v1/scans?branch_id={branch['id']}", headers=headers)
    assert response.status_code == 200
    assert len(response.json()) == 2


def test_cannot_trigger_scan_on_branch_belonging_to_another_users_project(client):
    headers_a, branch = _setup_project_with_branch(client, "scanowner@example.com")

    register_user(client, email="scanintruder@example.com", role="DEVELOPER")
    intruder_headers = _auth_header(client, "scanintruder@example.com")

    response = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=intruder_headers)
    assert response.status_code == 404


def test_project_manager_cannot_trigger_scan(client):
    headers, branch = _setup_project_with_branch(client, "scanpmowner@example.com")

    register_user(client, email="scanpm@example.com", role="PROJECT_MANAGER")
    pm_headers = _auth_header(client, "scanpm@example.com")

    # PM can't even see the branch (not their project) — but the RBAC check
    # (require_role dependency) fires before the ownership check, so this
    # correctly returns 403, not 404.
    response = client.post("/api/v1/scans", json={"branch_id": branch["id"]}, headers=pm_headers)
    assert response.status_code == 403


def test_scan_isolation_and_admin_access(client):
    a, branch_a = _setup_project_with_branch(client, 'alice@example.com')
    b, branch_b = _setup_project_with_branch(client, 'bob@example.com')
    ids = []
    for headers, branch in [(a, branch_a), (b, branch_b)]:
        response = client.post('/api/v1/scans', json={'branch_id': branch['id']}, headers=headers)
        assert response.status_code == 201
        ids.append(response.json()['id'])
    for headers, own, foreign, foreign_branch in [(a, ids[0], ids[1], branch_b), (b, ids[1], ids[0], branch_a)]:
        response = client.get('/api/v1/scans', headers=headers)
        assert response.status_code == 200
        assert [x['id'] for x in response.json()] == [own]
        assert client.get('/api/v1/scans', params={'branch_id': foreign_branch['id']}, headers=headers).status_code == 404
        assert client.get(f'/api/v1/scans/{foreign}', headers=headers).status_code == 404
    register_user(client, email='admin@example.com', role='ADMIN')
    admin = _auth_header(client, 'admin@example.com')
    assert {x['id'] for x in client.get('/api/v1/scans', headers=admin).json()} == set(ids)
