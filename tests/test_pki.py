"""
tests/test_pki.py – PKI / Certificate Authority tests
"""
from pathlib import Path


def _ensure_keys():
    """Bootstrap CA keys if running tests directly."""
    if not Path("ca_private/ca_private.pem").exists():
        import run as _r
        _r._bootstrap_keys()


def test_ca_cert_endpoint(client):
    res = client.get("/api/pki/ca-cert")
    assert res.status_code == 200
    data = res.get_json()
    assert "ca_certificate_pem" in data
    assert "BEGIN CERTIFICATE" in data["ca_certificate_pem"]


def test_csr_requires_auth(client):
    res = client.post("/api/pki/csr", json={"cert_type": "signing"})
    assert res.status_code == 401


def test_csr_spki_flow(client, auth_headers):
    """A signing certificate is issued only after its key signs a fresh challenge."""
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    import base64

    _ensure_keys()

    sig_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sig_spki = base64.b64encode(sig_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    challenge_res = client.post("/api/pki/csr/challenge", json={
        "cert_type": "signing",
        "spki_b64": sig_spki,
    }, headers=auth_headers)
    assert challenge_res.status_code == 200
    challenge_data = challenge_res.get_json()
    challenge = base64.b64decode(challenge_data["challenge"])
    sig_bytes = sig_key.sign(
        challenge,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )

    res = client.post("/api/pki/csr", json={
        "cert_type": "signing",
        "spki_b64": sig_spki,
        "challenge_token": challenge_data["challenge_token"],
        "challenge_response": base64.b64encode(challenge).decode(),
        "challenge_signature": base64.b64encode(sig_bytes).decode(),
    }, headers=auth_headers)

    assert res.status_code == 201, res.get_json()
    data = res.get_json()
    assert "certificate_pem" in data
    assert "serial_number" in data


def test_encryption_cert_requires_private_key_proof(client, auth_headers):
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    import base64

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    challenge_res = client.post("/api/pki/csr/challenge", json={
        "cert_type": "encryption",
        "spki_b64": spki,
    }, headers=auth_headers)
    assert challenge_res.status_code == 200
    challenge_data = challenge_res.get_json()
    encrypted_challenge = base64.b64decode(challenge_data["challenge"])
    challenge = key.decrypt(
        encrypted_challenge,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    response = client.post("/api/pki/csr", json={
        "cert_type": "encryption",
        "spki_b64": spki,
        "challenge_token": challenge_data["challenge_token"],
        "challenge_response": base64.b64encode(challenge).decode(),
    }, headers=auth_headers)
    assert response.status_code == 201, response.get_json()

    bad_response = client.post("/api/pki/csr", json={
        "cert_type": "encryption",
        "spki_b64": spki,
        "challenge_token": challenge_data["challenge_token"],
        "challenge_response": base64.b64encode(b"not the challenge").decode(),
    }, headers=auth_headers)
    assert bad_response.status_code == 400

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_spki = base64.b64encode(other_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    mismatched_key = client.post("/api/pki/csr", json={
        "cert_type": "encryption",
        "spki_b64": other_spki,
        "challenge_token": challenge_data["challenge_token"],
        "challenge_response": base64.b64encode(challenge).decode(),
    }, headers=auth_headers)
    assert mismatched_key.status_code == 400


def test_cert_validation_checks_owner_and_usage(
    client, auth_headers, certificate_factory, app
):
    from app.models.user import User, db

    with app.app_context():
        user = User.query.filter_by(username="testuser").first()
        user_id = user.user_id

    _, cert_id, cert_pem = certificate_factory("testuser", user_id, "signing")
    response = client.post("/api/pki/validate", json={
        "certificate_pem": cert_pem,
        "username": "testuser",
        "cert_type": "signing",
    }, headers=auth_headers)
    assert response.status_code == 200
    assert response.get_json()["valid"] is True

    wrong_usage = client.post("/api/pki/validate", json={
        "certificate_pem": cert_pem,
        "username": "testuser",
        "cert_type": "encryption",
    }, headers=auth_headers)
    assert wrong_usage.get_json()["valid"] is False
    wrong_owner = client.post("/api/pki/validate", json={
        "certificate_pem": cert_pem,
        "username": "somebody_else",
        "cert_type": "signing",
    }, headers=auth_headers)
    assert wrong_owner.get_json()["valid"] is False

    client.post("/api/auth/register", json={
        "username": "certificate_admin",
        "email": "certificate_admin@example.com",
        "password": "testpass123",
    })
    with app.app_context():
        admin = User.query.filter_by(username="certificate_admin").first()
        admin.is_admin = True
        db.session.commit()
    admin_login = client.post("/api/auth/login", json={
        "username": "certificate_admin",
        "password": "testpass123",
    }).get_json()
    admin_headers = {
        "Authorization": f"Bearer {admin_login['access_token']}",
        "Content-Type": "application/json",
    }
    revoked = client.post(
        f"/api/pki/certificates/{cert_id}/revoke",
        json={"reason": "test_revocation"},
        headers=admin_headers,
    )
    assert revoked.status_code == 200
    revoked_validation = client.post("/api/pki/validate", json={
        "certificate_pem": cert_pem,
        "username": "testuser",
        "cert_type": "signing",
    }, headers=auth_headers)
    assert revoked_validation.get_json()["valid"] is False


def test_revocation_requires_admin(client, auth_headers):
    res = client.post("/api/pki/certificates/1/revoke",
                      json={"reason": "test"},
                      headers=auth_headers)
    assert res.status_code == 403
