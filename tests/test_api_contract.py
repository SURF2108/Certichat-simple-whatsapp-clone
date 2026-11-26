"""Contract tests for REST endpoints not covered by the focused API tests."""
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.models.user import User, db


def _register_login(client, username, email):
    registration = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": "contractpass123"},
    )
    assert registration.status_code == 201, registration.get_json()
    login = client.post(
        "/api/auth/login",
        json={"username": username, "password": "contractpass123"},
    )
    assert login.status_code == 200, login.get_json()
    data = login.get_json()
    return data["access_token"], data["user_id"]


def _headers(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def test_auth_me_and_user_profile_routes(client):
    token, user_id = _register_login(client, "contract_user", "contract_user@example.com")
    other_token, other_id = _register_login(
        client, "contract_other", "contract_other@example.com"
    )

    me = client.get("/api/auth/me", headers=_headers(token))
    assert me.status_code == 200
    assert me.get_json()["user_id"] == user_id

    profile = client.get(f"/api/users/{other_id}", headers=_headers(token))
    assert profile.status_code == 200
    assert profile.get_json()["username"] == "contract_other"

    search = client.get("/api/users?q=contract_other", headers=_headers(token))
    assert search.status_code == 200
    assert [user["user_id"] for user in search.get_json()] == [other_id]

    missing_profile = client.get("/api/users/999999", headers=_headers(token))
    assert missing_profile.status_code == 404
    assert client.get("/api/auth/me", headers=_headers(other_token)).status_code == 200


def test_certificate_read_validate_status_revoke_and_crl_routes(
    app, client, auth_headers, certificate_factory
):
    from app.models.user import User

    current_user = client.get("/api/auth/me", headers=auth_headers).get_json()
    user_id = current_user["user_id"]
    _, cert_id, certificate_pem = certificate_factory(
        current_user["username"], user_id, "signing"
    )

    certificates = client.get(
        f"/api/pki/certificates/{user_id}?type=signing",
        headers=auth_headers,
    )
    assert certificates.status_code == 200
    assert certificates.get_json()[0]["certificate_id"] == cert_id

    status = client.get(f"/api/pki/certificates/{cert_id}/status")
    assert status.status_code == 200
    assert status.get_json()["status"] == "valid"

    validation = client.post(
        "/api/pki/validate",
        json={"certificate_pem": certificate_pem, "cert_type": "signing"},
        headers=auth_headers,
    )
    assert validation.status_code == 200
    assert validation.get_json()["valid"] is True

    admin_registration = client.post(
        "/api/auth/register",
        json={
            "username": "contract_admin_api",
            "email": "contract_admin_api@example.com",
            "password": "contractpass123",
        },
    )
    assert admin_registration.status_code == 201
    with app.app_context():
        admin = User.query.filter_by(username="contract_admin_api").one()
        admin.is_admin = True
        db.session.commit()
    admin_token = client.post(
        "/api/auth/login",
        json={"username": "contract_admin_api", "password": "contractpass123"},
    ).get_json()["access_token"]
    admin_headers = _headers(admin_token)

    revoked = client.post(
        f"/api/pki/certificates/{cert_id}/revoke",
        json={"reason": "contract-test"},
        headers=admin_headers,
    )
    assert revoked.status_code == 200

    status = client.get(f"/api/pki/certificates/{cert_id}/status")
    assert status.status_code == 200
    assert status.get_json()["status"] == "revoked"
    revoked_list = client.get(
        f"/api/pki/certificates/{user_id}", headers=auth_headers
    )
    assert revoked_list.status_code == 200
    assert all(item["certificate_id"] != cert_id for item in revoked_list.get_json())

    crl_response = client.get("/api/pki/crl")
    assert crl_response.status_code == 200
    crl = x509.load_pem_x509_crl(crl_response.data)
    parsed_certificate = x509.load_pem_x509_certificate(certificate_pem.encode())
    assert parsed_certificate.serial_number in {
        entry.serial_number for entry in crl
    }


def test_pkcs10_certificate_request_route(client, auth_headers):
    user = client.get("/api/auth/me", headers=auth_headers).get_json()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, user["username"])])
        )
        .sign(private_key, hashes.SHA256())
    )
    response = client.post(
        "/api/pki/csr",
        json={
            "cert_type": "signing",
            "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
        },
        headers=auth_headers,
    )
    assert response.status_code == 201, response.get_json()
    assert response.get_json()["certificate_id"]


def test_conversation_list_message_filter_and_socket_events(
    app, client, certificate_factory
):
    from app import socketio

    token_a, user_a = _register_login(
        client, "contract_chat_a", "contract_chat_a@example.com"
    )
    token_b, user_b = _register_login(
        client, "contract_chat_b", "contract_chat_b@example.com"
    )
    _, cert_id, _ = certificate_factory("contract_chat_a", user_a, "signing")
    headers_a = _headers(token_a)
    headers_b = _headers(token_b)

    created = client.post(
        "/api/conversations",
        json={"other_user_id": user_b},
        headers=headers_a,
    )
    assert created.status_code == 201
    conversation_id = created.get_json()["conversation_id"]

    listing = client.get("/api/conversations", headers=headers_a)
    assert listing.status_code == 200
    assert conversation_id in {
        row["conversation_id"] for row in listing.get_json()
    }

    message = client.post(
        f"/api/conversations/{conversation_id}/messages",
        json={
            "recipient_id": user_b,
            "ciphertext": "Y2lwaGVydGV4dA==",
            "nonce": "bm9uY2U=",
            "encrypted_aes_key": "a2V5",
            "signature": "c2ln",
            "sender_certificate_id": cert_id,
            "timestamp": "2026-01-01T12:00:00.000Z",
        },
        headers=headers_a,
    )
    assert message.status_code == 201, message.get_json()

    invalid_filter = client.get(
        f"/api/conversations/{conversation_id}/messages?since=not-a-date",
        headers=headers_b,
    )
    assert invalid_filter.status_code == 400
    future_filter = client.get(
        f"/api/conversations/{conversation_id}/messages?since=2099-01-01T00:00:00Z",
        headers=headers_b,
    )
    assert future_filter.status_code == 200
    assert future_filter.get_json() == []

    socket_client = socketio.test_client(app)
    socket_client.emit(
        "join",
        {"token": token_b, "conversation_id": conversation_id},
    )
    assert any(event["name"] == "joined" for event in socket_client.get_received())
    socket_client.emit("leave", {"conversation_id": conversation_id})
    socket_client.disconnect()


def test_admin_api_routes_and_disabled_user_token(client, app):
    from app import socketio
    from app.models.user import User

    user_token, user_id = _register_login(
        client, "contract_disable", "contract_disable@example.com"
    )
    user_headers = _headers(user_token)
    assert client.get("/admin/api/users", headers=user_headers).status_code == 403

    registration = client.post(
        "/api/auth/register",
        json={
            "username": "contract_admin_routes",
            "email": "contract_admin_routes@example.com",
            "password": "contractpass123",
        },
    )
    assert registration.status_code == 201
    with app.app_context():
        admin = User.query.filter_by(username="contract_admin_routes").one()
        admin.is_admin = True
        db.session.commit()
    admin_token = client.post(
        "/api/auth/login",
        json={"username": "contract_admin_routes", "password": "contractpass123"},
    ).get_json()["access_token"]
    admin_headers = _headers(admin_token)

    assert client.get("/admin/api/users", headers=admin_headers).status_code == 200
    assert client.get("/admin/api/certificates", headers=admin_headers).status_code == 200
    assert client.get("/admin/api/audit", headers=admin_headers).status_code == 200
    assert (
        client.get("/admin/api/audit?limit=not-a-number", headers=admin_headers).status_code
        == 400
    )

    disabled = client.post(
        f"/admin/api/users/{user_id}/disable",
        headers=admin_headers,
    )
    assert disabled.status_code == 200
    assert client.get("/api/auth/me", headers=user_headers).status_code == 401

    socket_client = socketio.test_client(app)
    socket_client.emit(
        "join",
        {"token": user_token, "conversation_id": 1},
    )
    events = socket_client.get_received()
    assert any(
        event["name"] == "error"
        and event["args"][0]["message"] == "Unauthorized"
        for event in events
    )
    socket_client.disconnect()


def test_api_route_registry_has_expected_rest_surface(app):
    registered_routes = {
        (method, rule.rule)
        for rule in app.url_map.iter_rules()
        for method in rule.methods - {"HEAD", "OPTIONS"}
        if rule.rule.startswith("/api/") or rule.rule.startswith("/admin/api/")
    }

    expected_routes = {
        ("POST", "/api/auth/register"),
        ("POST", "/api/auth/login"),
        ("GET", "/api/auth/me"),
        ("GET", "/api/users"),
        ("GET", "/api/users/<int:user_id>"),
        ("GET", "/api/pki/ca-cert"),
        ("GET", "/api/pki/crl"),
        ("POST", "/api/pki/csr/challenge"),
        ("POST", "/api/pki/csr"),
        ("GET", "/api/pki/certificates/<int:user_id>"),
        ("GET", "/api/pki/certificates/<int:cert_id>/status"),
        ("POST", "/api/pki/certificates/<int:cert_id>/revoke"),
        ("POST", "/api/pki/validate"),
        ("POST", "/api/conversations"),
        ("GET", "/api/conversations"),
        ("GET", "/api/conversations/<int:conv_id>/messages"),
        ("POST", "/api/conversations/<int:conv_id>/messages"),
        ("GET", "/admin/api/users"),
        ("POST", "/admin/api/users/<int:uid>/disable"),
        ("GET", "/admin/api/certificates"),
        ("GET", "/admin/api/audit"),
    }
    assert registered_routes == expected_routes


def test_react_spa_routes_serve_built_frontend(app):
    with app.test_client() as client:
        for path in ("/", "/login", "/register", "/chat", "/admin/"):
            response = client.get(path)
            assert response.status_code == 200, path
            assert b'<div id="root"></div>' in response.data
            assert b"/static/dist/assets/" in response.data

        entry = client.get("/static/dist/index.html")
        assert entry.status_code == 200
