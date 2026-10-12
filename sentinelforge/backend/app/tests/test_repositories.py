from unittest.mock import AsyncMock, patch

from app.tests.conftest import login_user, register_user


def _auth_header(client, email, password="ValidPass123"):
    tokens = login_user(client, email=email, password=password).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _create_project(client, headers, name="My App"):
    return client.post("/api/v1/projects", json={"name": name}, headers=headers).json()


FAKE_REPO_METADATA = {"default_branch": "main", "full_name": "octocat/Hello-World"}
FAKE_BRANCHES = [{"name": "main"}, {"name": "develop"}]


@patch("app.api.routes.repositories.github.fetch_branches", new_callable=AsyncMock)
@patch("app.api.routes.repositories.github.fetch_repository_metadata", new_callable=AsyncMock)
def test_connect_repository_success(mock_metadata, mock_branches, client):
    mock_metadata.return_value = FAKE_REPO_METADATA
    mock_branches.return_value = FAKE_BRANCHES

    register_user(client, email="dev@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev@example.com")
    project = _create_project(client, headers)

    response = client.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"url": "https://github.com/octocat/Hello-World"},
        headers=headers,
    )
    assert response.status_code == 201
    body = response.json()
    assert body["provider"] == "github"
    assert body["default_branch"] == "main"


@patch("app.api.routes.repositories.github.fetch_branches", new_callable=AsyncMock)
@patch("app.api.routes.repositories.github.fetch_repository_metadata", new_callable=AsyncMock)
def test_connecting_repository_syncs_branches(mock_metadata, mock_branches, client):
    mock_metadata.return_value = FAKE_REPO_METADATA
    mock_branches.return_value = FAKE_BRANCHES

    register_user(client, email="dev2@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev2@example.com")
    project = _create_project(client, headers)

    repo = client.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"url": "https://github.com/octocat/Hello-World"},
        headers=headers,
    ).json()

    branches = client.get(f"/api/v1/repositories/{repo['id']}/branches", headers=headers).json()
    branch_names = {b["name"] for b in branches}
    assert branch_names == {"main", "develop"}


def test_non_github_url_rejected(client):
    register_user(client, email="dev3@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev3@example.com")
    project = _create_project(client, headers)

    response = client.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"url": "https://gitlab.com/example/repo"},
        headers=headers,
    )
    assert response.status_code == 422  # Pydantic validator rejects non-GitHub URLs


def test_cannot_connect_repository_to_another_users_project(client):
    register_user(client, email="owner@example.com", role="DEVELOPER")
    register_user(client, email="intruder@example.com", role="DEVELOPER")

    owner_headers = _auth_header(client, "owner@example.com")
    intruder_headers = _auth_header(client, "intruder@example.com")

    project = _create_project(client, owner_headers, name="Owner Project")

    response = client.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"url": "https://github.com/octocat/Hello-World"},
        headers=intruder_headers,
    )
    assert response.status_code == 404


@patch("app.api.routes.repositories.github.fetch_repository_metadata", new_callable=AsyncMock)
def test_nonexistent_github_repo_returns_400(mock_metadata, client):
    from app.integrations.github import RepositoryNotAccessible

    mock_metadata.side_effect = RepositoryNotAccessible("Repository not found")

    register_user(client, email="dev4@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev4@example.com")
    project = _create_project(client, headers)

    response = client.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"url": "https://github.com/nonexistent-owner-xyz/nonexistent-repo-xyz"},
        headers=headers,
    )
    assert response.status_code == 400
