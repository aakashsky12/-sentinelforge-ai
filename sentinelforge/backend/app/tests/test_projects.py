from app.tests.conftest import login_user, register_user


def _auth_header(client, email, password="ValidPass123"):
    tokens = login_user(client, email=email, password=password).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_developer_can_create_project(client):
    register_user(client, email="dev@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev@example.com")
    response = client.post("/api/v1/projects", json={"name": "My App"}, headers=headers)
    assert response.status_code == 201
    assert response.json()["name"] == "My App"


def test_project_manager_cannot_create_project(client):
    register_user(client, email="pm@example.com", role="PROJECT_MANAGER")
    headers = _auth_header(client, "pm@example.com")
    response = client.post("/api/v1/projects", json={"name": "My App"}, headers=headers)
    assert response.status_code == 403


def test_unauthenticated_cannot_create_project(client):
    response = client.post("/api/v1/projects", json={"name": "My App"})
    assert response.status_code == 401


def test_user_only_sees_own_projects(client):
    register_user(client, email="alice@example.com", role="DEVELOPER")
    register_user(client, email="bob@example.com", role="DEVELOPER")

    alice_headers = _auth_header(client, "alice@example.com")
    bob_headers = _auth_header(client, "bob@example.com")

    client.post("/api/v1/projects", json={"name": "Alice Project"}, headers=alice_headers)
    client.post("/api/v1/projects", json={"name": "Bob Project"}, headers=bob_headers)

    alice_projects = client.get("/api/v1/projects", headers=alice_headers).json()
    assert len(alice_projects) == 1
    assert alice_projects[0]["name"] == "Alice Project"


def test_admin_sees_all_projects(client):
    register_user(client, email="alice2@example.com", role="DEVELOPER")
    register_user(client, email="admin2@example.com", role="ADMIN")

    alice_headers = _auth_header(client, "alice2@example.com")
    admin_headers = _auth_header(client, "admin2@example.com")

    client.post("/api/v1/projects", json={"name": "Alice Project 2"}, headers=alice_headers)

    admin_projects = client.get("/api/v1/projects", headers=admin_headers).json()
    assert len(admin_projects) == 1


def test_cannot_view_another_users_project_by_id(client):
    register_user(client, email="alice3@example.com", role="DEVELOPER")
    register_user(client, email="mallory@example.com", role="DEVELOPER")

    alice_headers = _auth_header(client, "alice3@example.com")
    mallory_headers = _auth_header(client, "mallory@example.com")

    project = client.post("/api/v1/projects", json={"name": "Secret Project"}, headers=alice_headers).json()

    response = client.get(f"/api/v1/projects/{project['id']}", headers=mallory_headers)
    assert response.status_code == 404  # not 403 — avoids confirming the project exists
