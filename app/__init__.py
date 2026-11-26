"""
app/__init__.py – Flask application factory
"""
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager
from flask_socketio import SocketIO

from app.config import Config

socketio = SocketIO(cors_allowed_origins="*")


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)

    # Extensions
    from app.models.user import db
    db.init_app(app)

    jwt = JWTManager(app)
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
