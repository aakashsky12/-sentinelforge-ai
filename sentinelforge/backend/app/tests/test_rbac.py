from app.core.config import settings
from app.tests.conftest import login_user, register_user


def _auth_header(client, email, password):
    tokens = login_user(client, email=email, password=password).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_developer_cannot_list_users(client):
    register_user(client, email="dev@example.com", role="DEVELOPER")
    headers = _auth_header(client, "dev@example.com", "ValidPass123")
    response = client.get("/api/v1/users", headers=headers)
    assert response.status_code == 403


def test_admin_can_list_users(client):
    register_user(client, email="admin@example.com", role="ADMIN")
    headers = _auth_header(client, "admin@example.com", "ValidPass123")
    response = client.get("/api/v1/users", headers=headers)
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_project_manager_cannot_list_users(client):
    register_user(client, email="pm@example.com", role="PROJECT_MANAGER")
    headers = _auth_header(client, "pm@example.com", "ValidPass123")
    response = client.get("/api/v1/users", headers=headers)
    assert response.status_code == 403


def test_security_analyst_cannot_list_users(client):
    register_user(client, email="analyst@example.com", role="SECURITY_ANALYST")
    headers = _auth_header(client, "analyst@example.com", "ValidPass123")
    response = client.get("/api/v1/users", headers=headers)
    assert response.status_code == 403


def test_unauthenticated_request_is_rejected(client):
    response = client.get("/api/v1/users")
    assert response.status_code == 401


def test_account_locks_after_max_failed_attempts(client):
    register_user(client, email="lockme@example.com")

    for _ in range(settings.MAX_FAILED_LOGIN_ATTEMPTS):
        response = login_user(client, email="lockme@example.com", password="WrongPassword1")
        assert response.status_code == 401

    # Even the CORRECT password is now rejected because the account is locked.
    response = login_user(client, email="lockme@example.com", password="ValidPass123")
    assert response.status_code == 401
    from app.models.user import User
    from app.security.lockout import is_locked
    assert is_locked(client.test_db.query(User).filter_by(email="lockme@example.com").one())


def test_successful_login_resets_failed_attempt_counter(client):
    register_user(client, email="resets@example.com")
    login_user(client, email="resets@example.com", password="WrongPassword1")
    login_user(client, email="resets@example.com", password="WrongPassword1")

    good_login = login_user(client, email="resets@example.com", password="ValidPass123")
    assert good_login.status_code == 200

    # Failed-attempt counter should have reset; account not locked after this.
    another_good_login = login_user(client, email="resets@example.com", password="ValidPass123")
    assert another_good_login.status_code == 200
