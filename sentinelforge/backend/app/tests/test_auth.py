from app.tests.conftest import login_user, register_user


def test_register_success(client):
    response = register_user(client)
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "user@example.com"
    assert body["role"] == "DEVELOPER"
    assert "password" not in body
    assert "password_hash" not in body


def test_register_rejects_weak_password(client):
    response = register_user(client, password="weakpass")  # no digit, no uppercase
    assert response.status_code == 422


def test_register_rejects_duplicate_email(client):
    register_user(client)
    response = register_user(client)
    assert response.status_code == 400


def test_register_rejects_invalid_role(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "x@example.com", "full_name": "X", "password": "ValidPass123", "role": "SUPERUSER"},
    )
    assert response.status_code == 422  # Pydantic enum validation rejects it before it reaches the DB


def test_login_success_returns_tokens(client):
    register_user(client)
    response = login_user(client)
    assert response.status_code == 200
    body = response.json()
    assert "access_token" in body
    assert "refresh_token" in body
    assert body["token_type"] == "bearer"


def test_login_wrong_password_fails(client):
    register_user(client)
    response = login_user(client, password="WrongPassword1")
    assert response.status_code == 401


def test_login_nonexistent_user_fails_generically(client):
    response = login_user(client, email="ghost@example.com")
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


def test_me_endpoint_requires_valid_token(client):
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_me_endpoint_returns_current_user(client):
    register_user(client)
    tokens = login_user(client).json()
    response = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert response.status_code == 200
    assert response.json()["email"] == "user@example.com"


def test_refresh_token_issues_new_access_token(client):
    register_user(client)
    tokens = login_user(client).json()
    response = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_access_token_cannot_be_used_as_refresh_token(client):
    register_user(client)
    tokens = login_user(client).json()
    response = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert response.status_code == 401


def test_public_registration_cannot_create_admin(client):
    response = client.post('/api/v1/auth/register', json={
        'email': 'attacker@example.com', 'full_name': 'Attacker',
        'password': 'ValidPass123', 'role': 'ADMIN'})
    assert response.status_code == 422
    assert login_user(client, email='attacker@example.com').status_code == 401
