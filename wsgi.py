"""
CertiChat – wsgi.py
Production WSGI entrypoint compatible with Gunicorn, uWSGI, and PaaS providers.
"""
import os
from run import _bootstrap_keys
from app import create_app, socketio
from app.models.user import db

# Ensure cryptographic keys (CA root and JWT RS256 key pair) exist
_bootstrap_keys()

app = create_app()

with app.app_context():
    db.create_all()
    from app.migrations import migrate_schema
    migrate_schema()

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port, allow_unsafe_werkzeug=True)
