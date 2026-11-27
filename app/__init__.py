"""
app/__init__.py – Flask application factory
"""
import os

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager
from flask_socketio import SocketIO

from app.config import Config

_cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "").split(",")
    if origin.strip()
]
_render_url = os.getenv("RENDER_EXTERNAL_URL", "").strip()
if _render_url and _render_url not in _cors_origins:
    _cors_origins.append(_render_url)

socketio = SocketIO(
    cors_allowed_origins=_cors_origins if _cors_origins else None
)


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    if not app.config.get("TESTING") and not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY must be set to a non-empty deployment secret")

    # Extensions
    from app.models.user import db, User
    db.init_app(app)

    jwt = JWTManager(app)

    @jwt.token_in_blocklist_loader
    def is_user_inactive(jwt_header, jwt_payload):
        try:
            user_id = int(jwt_payload["sub"])
        except (KeyError, TypeError, ValueError):
            return True
        user = db.session.get(User, user_id)
        return user is None or user.account_status != "active"

    socketio.init_app(app)

    # Blueprints
    from app.auth.routes import auth_bp
    from app.users.routes import users_bp
    from app.pki.routes import pki_bp
    from app.messaging.routes import messaging_bp
    from app.admin.routes import admin_bp

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(users_bp, url_prefix="/api/users")
    app.register_blueprint(pki_bp, url_prefix="/api/pki")
    app.register_blueprint(messaging_bp, url_prefix="/api/conversations")

    # Admin dashboard served at /admin
    app.register_blueprint(admin_bp, url_prefix="/admin")

    # Page routes (serve HTML templates)
    from app.pages import pages_bp
    app.register_blueprint(pages_bp)

    # Socket.IO events
    from app.messaging import socket_events  # noqa: F401

    return app
