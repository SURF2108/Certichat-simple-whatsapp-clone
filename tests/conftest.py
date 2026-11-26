"""
tests/conftest.py – shared pytest fixtures
"""
import pytest
import os
import sys

# Ensure app package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import create_app, socketio
from app.models.user import db as _db
from app.config import Config


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    JWT_PRIVATE_KEY = ""  # Overridden in fixture
    JWT_PUBLIC_KEY  = ""


@pytest.fixture(scope="session")
def app():
    """Bootstrap CA + JWT keys then create test app."""
    import subprocess, sys
    # Bootstrap keys so JWT RS256 works in tests
    from pathlib import Path
    if not Path("ca_private/jwt_private.pem").exists():
        import run as _r
        _r._bootstrap_keys()

    # Re-read keys into config
    TestConfig.JWT_PRIVATE_KEY = Path("ca_private/jwt_private.pem").read_text()
    TestConfig.JWT_PUBLIC_KEY  = Path("ca_private/jwt_public.pem").read_text()
    TestConfig.CA_PRIVATE_KEY_PATH = "ca_private/ca_private.pem"
    TestConfig.CA_CERTIFICATE_PATH = "ca_private/ca_cert.pem"

    _app = create_app(TestConfig)
    with _app.app_context():
        _db.create_all()
        yield _app
        _db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_headers(client):
    """Register + login a test user, return JWT auth headers."""
    client.post("/api/auth/register", json={
        "username": "testuser", "email": "test@example.com", "password": "testpass123"
    })
    res = client.post("/api/auth/login", json={
        "username": "testuser", "password": "testpass123"
    })
    token = res.get_json()["access_token"]
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
