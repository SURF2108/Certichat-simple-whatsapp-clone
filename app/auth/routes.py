"""
app/auth/routes.py – /api/auth/register and /api/auth/login
"""
from datetime import timedelta
import threading
import time

from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity

from app.models.user import db, User
from app.auth.service import hash_password, verify_password, log_event

auth_bp = Blueprint("auth", __name__)
_auth_attempts = {}
_auth_attempts_lock = threading.Lock()


def _auth_rate_limited(scope: str, limit: int, window_seconds: int = 60) -> bool:
    now = time.monotonic()
    key = f"{scope}:{request.remote_addr}"
    with _auth_attempts_lock:
        entries = _auth_attempts.setdefault(key, [])
        entries[:] = [timestamp for timestamp in entries if now - timestamp < window_seconds]
        if len(entries) >= limit:
            return True
        entries.append(now)
    return False


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    if _auth_rate_limited(f"register:{username}", 10):
        return jsonify(error="Too many registration attempts"), 429
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or not password:
        return jsonify(error="username, email and password are required"), 400
    if len(password) < 8:
        return jsonify(error="Password must be at least 8 characters"), 400

    if User.query.filter(
        (User.username == username) | (User.email == email)
    ).first():
        return jsonify(error="Username or email already registered"), 409

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
    )
    db.session.add(user)
    db.session.commit()
    log_event(None, user.user_id, "register", f"New user: {username}")
    return jsonify(message="Registered successfully", user_id=user.user_id), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    if _auth_rate_limited(f"login:{username}", 5):
        return jsonify(error="Too many login attempts"), 429
    password = data.get("password") or ""

    user = User.query.filter_by(username=username).first()
    if not user or not verify_password(user.password_hash, password):
        return jsonify(error="Invalid credentials"), 401
    if user.account_status != "active":
        return jsonify(error="Account disabled"), 403

    expires = timedelta(seconds=current_app.config["JWT_ACCESS_TOKEN_EXPIRES"])
    token = create_access_token(
        identity=str(user.user_id),
        expires_delta=expires,
        additional_claims={"username": user.username, "is_admin": user.is_admin},
    )
    log_event(None, user.user_id, "login", f"Login: {username}")
    return jsonify(
        access_token=token,
        user_id=user.user_id,
        username=user.username,
        is_admin=user.is_admin,
    ), 200


@auth_bp.route("/me", methods=["GET"])
@jwt_required()
def me():
    uid = int(get_jwt_identity())
    user = User.query.get_or_404(uid)
    return jsonify(user.to_public_dict()), 200
