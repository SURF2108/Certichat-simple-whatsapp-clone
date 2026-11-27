"""
CertiChat – wsgi.py
Production WSGI entrypoint compatible with Gunicorn, uWSGI, and PaaS providers.
"""
import os
from pathlib import Path
from run import _bootstrap_keys

# Ensure cryptographic keys (CA root and JWT RS256 key pair) exist BEFORE importing app/Config
_bootstrap_keys()

from app import create_app, socketio
from app.models.user import db

app = create_app()

with app.app_context():
    db.create_all()
    from app.migrations import migrate_schema
    migrate_schema()
    instance_dir = Path(app.instance_path)
    try:
        instance_dir.chmod(0o700)
    except PermissionError:
        pass
    database_file = instance_dir / "certichat.db"
    if database_file.exists():
        try:
            database_file.chmod(0o600)
        except PermissionError:
            pass

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    socketio.run(app, host="127.0.0.1", port=port, allow_unsafe_werkzeug=False)
