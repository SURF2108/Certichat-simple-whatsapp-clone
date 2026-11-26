"""
tests/test_auth.py – Authentication tests
"""
import pytest


def test_register_success(client):
    res = client.post("/api/auth/register", json={
        "username": "alice", "email": "alice@example.com", "password": "password123"
    })
    assert res.status_code == 201
    data = res.get_json()
    assert "user_id" in data


def test_register_duplicate(client):
    client.post("/api/auth/register", json={
        "username": "bob", "email": "bob@example.com", "password": "password123"
    })
    res = client.post("/api/auth/register", json={
        "username": "bob", "email": "bob@example.com", "password": "password123"
    })
    assert res.status_code == 409


def test_register_short_password(client):
    res = client.post("/api/auth/register", json={
        "username": "eve", "email": "eve@example.com", "password": "short"
    })
    assert res.status_code == 400


def test_login_success(client):
    client.post("/api/auth/register", json={
        "username": "carol", "email": "carol@example.com", "password": "mypassword1"
    })
    res = client.post("/api/auth/login", json={
        "username": "carol", "password": "mypassword1"
    })
    assert res.status_code == 200
    assert "access_token" in res.get_json()


def test_login_wrong_password(client):
    client.post("/api/auth/register", json={
        "username": "dave", "email": "dave@example.com", "password": "rightpass1"
    })
    res = client.post("/api/auth/login", json={
        "username": "dave", "password": "wrongpass"
    })
    assert res.status_code == 401


def test_protected_route_no_token(client):
    res = client.get("/api/users")
    assert res.status_code == 401


def test_protected_route_bad_token(client):
    res = client.get("/api/users", headers={"Authorization": "Bearer badtoken"})
    assert res.status_code == 422


def test_protected_route_valid_token(client, auth_headers):
    res = client.get("/api/users", headers=auth_headers)
    assert res.status_code == 200
