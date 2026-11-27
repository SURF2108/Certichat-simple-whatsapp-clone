"""
tests/test_messaging.py – Messaging API tests
"""
import pytest
import json
import base64
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def _sign_envelope(private_key, envelope):
    signed_bytes = json.dumps(
        envelope,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    signature = private_key.sign(
        signed_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode()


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


def test_send_encrypted_message(client, certificate_factory):
    token_a, uid_a = _register_login(client, "enc_a", "enca@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "enc_b", "encb@test.com", "msgpass123")
    signing_key, cert_id, _ = certificate_factory("enc_a", uid_a, "signing")

    conv_res = client.post("/api/conversations",
                           json={"other_user_id": uid_b}, headers=_hdr(token_a))
    conv_id = conv_res.get_json()["conversation_id"]

    envelope = {
        "sender_id": uid_a,
        "recipient_id": uid_b,
        "conversation_id": conv_id,
        "ciphertext": "dGVzdGNpcGhlcnRleHQ=",   # base64 dummy
        "nonce": "dGVzdG5vbmNl",
        "encrypted_aes_key": "dGVzdGtleQ==",
        "sender_certificate_id": cert_id,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    msg_res = client.post(
        f"/api/conversations/{conv_id}/messages",
        json={**{key: value for key, value in envelope.items() if key != "sender_id"},
              "signature": _sign_envelope(signing_key, envelope)},
        headers=_hdr(token_a),
    )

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


def test_message_retrieval(client, certificate_factory):
    token_a, uid_a = _register_login(client, "retr_a", "retra@test.com", "msgpass123")
    token_b, uid_b = _register_login(client, "retr_b", "retrb@test.com", "msgpass123")
    signing_key, cert_id, _ = certificate_factory("retr_a", uid_a, "signing")

    conv_res = client.post("/api/conversations",
                           json={"other_user_id": uid_b}, headers=_hdr(token_a))
    conv_id = conv_res.get_json()["conversation_id"]

    envelope = {
        "sender_id": uid_a,
        "recipient_id": uid_b,
        "conversation_id": conv_id,
        "ciphertext": "Y2lwaGVydGV4dA==",
        "nonce": "bm9uY2U=",
        "encrypted_aes_key": "a2V5",
        "sender_certificate_id": cert_id,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    client.post(
        f"/api/conversations/{conv_id}/messages",
        json={**{key: value for key, value in envelope.items() if key != "sender_id"},
              "signature": _sign_envelope(signing_key, envelope)},
        headers=_hdr(token_a),
    )

    get_res = client.get(f"/api/conversations/{conv_id}/messages", headers=_hdr(token_b))
    assert get_res.status_code == 200
    msgs = get_res.get_json()
    assert len(msgs) >= 1
    assert msgs[0]["ciphertext"] == "Y2lwaGVydGV4dA=="


def test_encrypted_message_round_trip_and_tamper_detection(
    client, certificate_factory
):
    import base64
    import json

    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    token_a, uid_a = _register_login(
        client, "roundtrip_a", "roundtrip_a@test.com", "msgpass123"
    )
    token_b, uid_b = _register_login(
        client, "roundtrip_b", "roundtrip_b@test.com", "msgpass123"
    )
    sender_signing_key, sender_cert_id, sender_cert_pem = certificate_factory(
        "roundtrip_a", uid_a, "signing"
    )
    recipient_encryption_key, _, _ = certificate_factory(
        "roundtrip_b", uid_b, "encryption"
    )

    conv = client.post(
        "/api/conversations",
        json={"other_user_id": uid_b},
        headers=_hdr(token_a),
    ).get_json()

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = b"\x00" * 12
    plaintext = b"end-to-end test message"
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    wrapped_key = recipient_encryption_key.public_key().encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    envelope = {
        "sender_id": uid_a,
        "recipient_id": uid_b,
        "conversation_id": conv["conversation_id"],
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "encrypted_aes_key": base64.b64encode(wrapped_key).decode(),
        "sender_certificate_id": sender_cert_id,
    }
    signed_bytes = json.dumps(
        envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode()
    signature = sender_signing_key.sign(
        signed_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )

    send = client.post(
        f"/api/conversations/{conv['conversation_id']}/messages",
        json={
            **envelope,
            "signature": base64.b64encode(signature).decode(),
        },
        headers=_hdr(token_a),
    )
    assert send.status_code == 201, send.get_json()
    stored = client.get(
        f"/api/conversations/{conv['conversation_id']}/messages",
        headers=_hdr(token_b),
    ).get_json()[0]
    assert stored["timestamp"] == envelope["timestamp"]

    from cryptography import x509
    sender_cert = x509.load_pem_x509_certificate(sender_cert_pem.encode())
    sender_cert.public_key().verify(
        base64.b64decode(stored["signature"]),
        json.dumps(
            {
                key: stored[key]
                for key in envelope
            },
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    unwrapped_key = recipient_encryption_key.decrypt(
        base64.b64decode(stored["encrypted_aes_key"]),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert AESGCM(unwrapped_key).decrypt(
        base64.b64decode(stored["nonce"]),
        base64.b64decode(stored["ciphertext"]),
        None,
    ) == plaintext

    tampered = dict(stored)
    tampered["ciphertext"] = base64.b64encode(
        bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    ).decode()
    tampered_envelope = {key: tampered[key] for key in envelope}
    with pytest.raises(InvalidSignature):
        sender_cert.public_key().verify(
            base64.b64decode(tampered["signature"]),
            json.dumps(
                tampered_envelope,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    with pytest.raises(InvalidTag):
        AESGCM(unwrapped_key).decrypt(
            base64.b64decode(tampered["nonce"]),
            base64.b64decode(tampered["ciphertext"]),
            None,
        )
    with pytest.raises(ValueError):
        wrong_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        wrong_key.decrypt(
            base64.b64decode(stored["encrypted_aes_key"]),
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
