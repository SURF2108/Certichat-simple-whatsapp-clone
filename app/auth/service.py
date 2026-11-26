"""
app/auth/service.py – password hashing, JWT helpers, audit logging
"""
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(raw: str) -> str:
    return ph.hash(raw)


def verify_password(hashed: str, raw: str) -> bool:
    try:
        ph.verify(hashed, raw)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def log_event(app_ctx, actor_id, event_type: str, details: str = "") -> None:
    """Write an audit log entry. Must be called inside an application context."""
    from app.models.user import db, AuditEvent
    ev = AuditEvent(actor_user_id=actor_id, event_type=event_type, details=details)
    db.session.add(ev)
    db.session.commit()
