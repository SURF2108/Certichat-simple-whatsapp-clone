"""
tests/test_messaging.py – Messaging API tests
"""
import pytest
import json


def _register_login(client, username, email, password):
    client.post("/api/auth/register", json={
        "username": username, "email": email, "password": password
    })
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    data = res.get_json()
    return data["access_token"], data["user_id"]


def _hdr(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def test_create_conversation(client):
    token_a, uid_a = _register_login(client, "msguser_a", "msga@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "msguser_b", "msgb@test.com", "msgpass123")

    res = client.post("/api/conversations",
                      json={"other_user_id": uid_b},
                      headers=_hdr(token_a))
    assert res.status_code in (200, 201)
    conv_id = res.get_json()["conversation_id"]
    assert conv_id


def test_create_conversation_idempotent(client):
    token_a, uid_a = _register_login(client, "idm_a", "idma@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "idm_b", "idmb@test.com", "msgpass123")

    r1 = client.post("/api/conversations", json={"other_user_id": uid_b}, headers=_hdr(token_a))
    r2 = client.post("/api/conversations", json={"other_user_id": uid_b}, headers=_hdr(token_a))
    assert r1.get_json()["conversation_id"] == r2.get_json()["conversation_id"]


def test_send_encrypted_message(client):
    token_a, uid_a = _register_login(client, "enc_a", "enca@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "enc_b", "encb@test.com", "msgpass123")

    conv_res = client.post("/api/conversations",
                           json={"other_user_id": uid_b}, headers=_hdr(token_a))
    conv_id = conv_res.get_json()["conversation_id"]

    msg_res = client.post(f"/api/conversations/{conv_id}/messages", json={
        "recipient_id": uid_b,
        "ciphertext": "dGVzdGNpcGhlcnRleHQ=",   # base64 dummy
        "nonce": "dGVzdG5vbmNl",
        "encrypted_aes_key": "dGVzdGtleQ==",
        "signature": "dGVzdHNpZ25hdHVyZQ==",
    }, headers=_hdr(token_a))

    assert msg_res.status_code == 201
    data = msg_res.get_json()
    assert data["sender_id"] == uid_a
    assert data["ciphertext"] == "dGVzdGNpcGhlcnRleHQ="
    # Server must NOT store plaintext — no "plaintext" field
    assert "plaintext" not in data


def test_unauthorized_conversation_access(client):
    token_a, uid_a = _register_login(client, "unauth_a", "uauth_a@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "unauth_b", "uauth_b@test.com", "msgpass123")
    token_c, uid_c = _register_login(client, "unauth_c", "uauth_c@test.com", "msgpass123")

    conv_res = client.post("/api/conversations",
                           json={"other_user_id": uid_b}, headers=_hdr(token_a))
    conv_id = conv_res.get_json()["conversation_id"]

    # User C tries to read A<->B conversation
    res = client.get(f"/api/conversations/{conv_id}/messages", headers=_hdr(token_c))
    assert res.status_code == 403


def test_message_retrieval(client):
    token_a, uid_a = _register_login(client, "retr_a", "retra@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "retr_b", "retrb@test.com", "msgpass123")

    conv_res = client.post("/api/conversations",
                           json={"other_user_id": uid_b}, headers=_hdr(token_a))
    conv_id = conv_res.get_json()["conversation_id"]

    client.post(f"/api/conversations/{conv_id}/messages", json={
        "recipient_id": uid_b,
        "ciphertext": "Y2lwaGVydGV4dA==",
        "nonce": "bm9uY2U=",
        "encrypted_aes_key": "a2V5",
        "signature": "c2ln",
    }, headers=_hdr(token_a))

    get_res = client.get(f"/api/conversations/{conv_id}/messages", headers=_hdr(token_b))
    assert get_res.status_code == 200
    msgs = get_res.get_json()
    assert len(msgs) >= 1
    assert msgs[0]["ciphertext"] == "Y2lwaGVydGV4dA=="
