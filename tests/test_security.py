"""
tests/test_security.py – Security-specific tests (tamper, token manipulation, etc.)
"""
import pytest
import json
import base64
import time


def _register_login(client, username, email, password):
    client.post("/api/auth/register", json={
        "username": username, "email": email, "password": password
    })
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    data = res.get_json()
    return data["access_token"], data["user_id"]


def _hdr(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def test_missing_jwt_rejected(client):
    res = client.get("/api/users")
    assert res.status_code == 401


def test_expired_jwt_rejected(client):
    """Create a token with 0-second expiry and verify it is rejected."""
    from app.models.user import User, db
    from flask_jwt_extended import create_access_token
    from datetime import timedelta

    with client.application.app_context():
        # Ensure user exists
        user = User.query.filter_by(username="sec_exp").first()
        if not user:
            from app.auth.service import hash_password
            user = User(username="sec_exp", email="sec_exp@test.com",
                        password_hash=hash_password("testpass999"))
            db.session.add(user)
            db.session.commit()

        # Create a token that expired 1 second ago
        token = create_access_token(
            identity=str(user.user_id),
            expires_delta=timedelta(seconds=-1),
        )

    res = client.get("/api/users", headers=_hdr(token))
    assert res.status_code == 401


def test_tampered_jwt_rejected(client):
    token_a, _ = _register_login(client, "sec_tam_a", "secta@test.com", "testpass999")
    # Tamper with payload
    parts = token_a.split(".")
    # Flip one char in the payload
    padded = parts[1] + "=="
    decoded = base64.b64decode(padded.encode()).decode("utf-8", errors="replace")
    tampered = decoded.replace('"sub"', '"xub"')
    parts[1] = base64.b64encode(tampered.encode()).decode().rstrip("=")
    tampered_token = ".".join(parts)

    res = client.get("/api/users", headers=_hdr(tampered_token))
    assert res.status_code == 422


def test_csr_wrong_username_rejected(client):
    """CSR challenge with username not matching authenticated user should fail."""
    from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
    from cryptography.hazmat.primitives import hashes, serialization
    import json

    token_a, uid_a = _register_login(client, "csrwrong_a", "csrwronga@test.com", "testpass999")

    sig_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    enc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    sig_spki = base64.b64encode(sig_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()
    enc_spki = base64.b64encode(enc_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()

    # Challenge claims to be a different user
    challenge = json.dumps({
        "username": "completely_different_user",
        "cert_type": "signing",
        "sig_spki": sig_spki,
        "enc_spki": enc_spki,
        "ts": int(time.time() * 1000),
    })
    sig_bytes = sig_key.sign(
        challenge.encode(), asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32
        ), hashes.SHA256()
    )

    res = client.post("/api/pki/csr", json={
        "cert_type": "signing",
        "spki_b64": sig_spki,
        "challenge": challenge,
        "challenge_signature": base64.b64encode(sig_bytes).decode(),
        "sig_spki": sig_spki,
        "enc_spki": enc_spki,
    }, headers=_hdr(token_a))

    assert res.status_code == 400  # username mismatch in challenge


def test_csr_bad_signature_rejected(client):
    """CSR with invalid proof-of-possession signature should fail."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    token_a, _ = _register_login(client, "csrbadsig", "csrbadsig@test.com", "testpass999")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )).decode()

    challenge = json.dumps({
        "username": "csrbadsig",
        "cert_type": "signing",
        "sig_spki": spki,
        "enc_spki": spki,
        "ts": int(time.time() * 1000),
    })

    res = client.post("/api/pki/csr", json={
        "cert_type": "signing",
        "spki_b64": spki,
        "challenge": challenge,
        "challenge_signature": base64.b64encode(b"invalidsignature!!").decode(),
        "sig_spki": spki,
        "enc_spki": spki,
    }, headers=_hdr(token_a))

    assert res.status_code == 400


def test_plaintext_not_stored(client):
    """Verify the message endpoint returns ciphertext, not plaintext."""
    token_a, uid_a = _register_login(client, "plain_a", "plaina@test.com", "testpass999")
    token_b, uid_b = _register_login(client, "plain_b", "plainb@test.com", "testpass999")

    conv = client.post("/api/conversations",
                       json={"other_user_id": uid_b}, headers=_hdr(token_a)).get_json()
    cid = conv["conversation_id"]

    client.post(f"/api/conversations/{cid}/messages", json={
        "recipient_id": uid_b,
        "ciphertext": "THISISNOTPLAINTEXT",
        "nonce": "bm9uY2U=",
        "encrypted_aes_key": "a2V5",
        "signature": "c2ln",
    }, headers=_hdr(token_a))

    msgs = client.get(f"/api/conversations/{cid}/messages", headers=_hdr(token_b)).get_json()
    # Server returns exactly what was stored – ciphertext, not decoded plaintext
    assert any(m.get("ciphertext") == "THISISNOTPLAINTEXT" for m in msgs)
    for m in msgs:
        assert "plaintext" not in m
