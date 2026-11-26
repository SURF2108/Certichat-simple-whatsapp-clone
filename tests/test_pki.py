"""
tests/test_pki.py – PKI / Certificate Authority tests
"""
import pytest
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
    """
    Test the SPKI-based certificate request (semester-project simplification).
    We use the cryptography library server-side to simulate what the browser does.
    """
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    import base64, json, time

    _ensure_keys()

    # Generate RSA signing key pair (simulating browser)
    sig_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    enc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    sig_spki = base64.b64encode(sig_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    enc_spki = base64.b64encode(enc_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()

    challenge = json.dumps({
        "username": "testuser",
        "cert_type": "signing",
        "sig_spki": sig_spki,
        "enc_spki": enc_spki,
        "ts": int(time.time() * 1000),
    })
    sig_bytes = sig_key.sign(
        challenge.encode("utf-8"),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    sig_b64 = base64.b64encode(sig_bytes).decode()

    res = client.post("/api/pki/csr", json={
        "cert_type": "signing",
        "spki_b64": sig_spki,
        "challenge": challenge,
        "challenge_signature": sig_b64,
        "sig_spki": sig_spki,
        "enc_spki": enc_spki,
    }, headers=auth_headers)

    assert res.status_code == 201, res.get_json()
    data = res.get_json()
    assert "certificate_pem" in data
    assert "serial_number" in data


def test_cert_validation_endpoint(client, auth_headers):
    res = client.get("/api/pki/ca-cert")
    ca_pem = res.get_json()["ca_certificate_pem"]

    # Validate the CA cert itself (not a user cert, but tests the endpoint)
    res2 = client.post("/api/pki/validate", json={
        "certificate_pem": ca_pem,
    }, headers=auth_headers)
    # CA cert is not issued by itself in the standard sense (self-signed → valid CA sig)
    assert res2.status_code == 200


def test_revocation_requires_admin(client, auth_headers):
    res = client.post("/api/pki/certificates/1/revoke",
                      json={"reason": "test"},
                      headers=auth_headers)
    assert res.status_code == 403
