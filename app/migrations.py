"""Small forward-compatible database changes for the SQLite prototype."""
from sqlalchemy import inspect, text

from app.models.user import db


def migrate_schema() -> None:
    """Add columns introduced after a database was first created."""
    inspector = inspect(db.engine)
    if "messages" not in inspector.get_table_names():
        return

    message_columns = {
        column["name"] for column in inspector.get_columns("messages")
    }
    if "envelope_timestamp" not in message_columns:
        with db.engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE messages ADD COLUMN envelope_timestamp VARCHAR(40)")
            )
    if "sender_encrypted_aes_key" not in message_columns:
        with db.engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE messages ADD COLUMN sender_encrypted_aes_key TEXT")
            )
