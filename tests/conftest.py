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
from app.models.user import Certificate


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only-secret"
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


@pytest.fixture
def certificate_factory(app):
    """Create a real CA-issued test certificate and return its private key and row."""
    def create_certificate(username, user_id, cert_type):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from app.pki.ca import issue_certificate

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, username),
            ]))
            .sign(private_key, hashes.SHA256())
        )
        with app.app_context():
            cert = issue_certificate(
                csr,
                cert_type,
                username,
                app.config["CA_CERT_VALIDITY_DAYS"],
                app.config["CA_PRIVATE_KEY_PATH"],
                app.config["CA_CERTIFICATE_PATH"],
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
            row = Certificate(
                user_id=user_id,
                certificate_pem=cert_pem,
                certificate_type=cert_type,
                serial_number=format(cert.serial_number, "x"),
                expires_at=cert.not_valid_after_utc,
                status="valid",
            )
            _db.session.add(row)
            _db.session.commit()
            return private_key, row.certificate_id, cert_pem

    return create_certificate
