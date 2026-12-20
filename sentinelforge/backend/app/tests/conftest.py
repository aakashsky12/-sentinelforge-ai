import os
import secrets
# Tests create isolated ephemeral signing material; never rely on a shipped secret.
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(64))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models.user import Role, RoleName, User
from app.security.rate_limit import reset_rate_limits

# In-memory SQLite, fresh schema per test function — fast and fully isolated.
TEST_DATABASE_URL = "sqlite:///:memory:"


@pytest.fixture()
def db_session():
    engine = create_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSessionLocal()

    # Seed roles exactly like the real seed migration does.
    for name in [r.value for r in RoleName]:
        session.add(Role(name=name))
    session.commit()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session):
    reset_rate_limits()
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        test_client.test_db = db_session
        yield test_client
    app.dependency_overrides.clear()


def register_user(client, email="user@example.com", password="ValidPass123", role="DEVELOPER", full_name="Test User"):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )
    if response.status_code == 201 and role != "DEVELOPER":
        db = client.test_db
        user = db.query(User).filter_by(email=email).one()
        user.role_id = db.query(Role).filter_by(name=role).one().id
        db.commit()
    return response


def login_user(client, email="user@example.com", password="ValidPass123"):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})
