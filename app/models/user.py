"""
app/models/user.py – SQLAlchemy models for all tables
"""
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _utc_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class User(db.Model):
    __tablename__ = "users"
    user_id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    account_status = db.Column(db.String(16), default="active", nullable=False)

    certificates = db.relationship("Certificate", back_populates="owner", lazy="dynamic")
    sent_messages = db.relationship(
        "Message", foreign_keys="Message.sender_id", back_populates="sender", lazy="dynamic"
    )

    def to_public_dict(self):
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "created_at": self.created_at.isoformat(),
            "account_status": self.account_status,
        }


class Certificate(db.Model):
    __tablename__ = "certificates"
    certificate_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    certificate_pem = db.Column(db.Text, nullable=False)
    certificate_type = db.Column(db.String(16), nullable=False)  # "encryption" | "signing"
    serial_number = db.Column(db.String(64), unique=True, nullable=False)
    issued_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    status = db.Column(db.String(16), default="valid", nullable=False)  # valid|revoked|expired

    owner = db.relationship("User", back_populates="certificates")
    revocation = db.relationship("RevokedCertificate", back_populates="certificate", uselist=False)

    def to_dict(self, include_pem=True):
        d = {
            "certificate_id": self.certificate_id,
            "user_id": self.user_id,
            "certificate_type": self.certificate_type,
            "serial_number": self.serial_number,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "status": self.status,
        }
        if include_pem:
            d["certificate_pem"] = self.certificate_pem
        return d


class Conversation(db.Model):
    __tablename__ = "conversations"
    conversation_id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    members = db.relationship("ConversationMember", back_populates="conversation", lazy="dynamic")
    messages = db.relationship("Message", back_populates="conversation", lazy="dynamic")


class ConversationMember(db.Model):
    __tablename__ = "conversation_members"
    id = db.Column(db.Integer, primary_key=True)
    conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.conversation_id"), nullable=False
    )
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)

    conversation = db.relationship("Conversation", back_populates="members")
    user = db.relationship("User")


class Message(db.Model):
    __tablename__ = "messages"
    message_id = db.Column(db.Integer, primary_key=True)
    conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.conversation_id"), nullable=False
    )
    sender_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)

    # Encrypted payload (base64-encoded)
    ciphertext = db.Column(db.Text, nullable=False)         # AES-GCM ciphertext + tag
    nonce = db.Column(db.Text, nullable=False)              # AES-GCM nonce
    encrypted_aes_key = db.Column(db.Text, nullable=False)  # RSA-OAEP wrapped AES key (for recipient)
    sender_encrypted_aes_key = db.Column(db.Text, nullable=True)  # RSA-OAEP wrapped AES key (for sender)
    signature = db.Column(db.Text, nullable=False)          # RSA-PSS over canonical envelope
    sender_certificate_id = db.Column(
        db.Integer, db.ForeignKey("certificates.certificate_id"), nullable=True
    )
    envelope_timestamp = db.Column(db.String(40), nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    delivery_status = db.Column(db.String(16), default="pending", nullable=False)

    conversation = db.relationship("Conversation", back_populates="messages")
    sender = db.relationship("User", foreign_keys=[sender_id], back_populates="sent_messages")
    recipient = db.relationship("User", foreign_keys=[recipient_id])
    sender_certificate = db.relationship("Certificate", foreign_keys=[sender_certificate_id])

    def to_dict(self):
        return {
            "message_id": self.message_id,
            "conversation_id": self.conversation_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "ciphertext": self.ciphertext,
            "nonce": self.nonce,
            "encrypted_aes_key": self.encrypted_aes_key,
            "sender_encrypted_aes_key": self.sender_encrypted_aes_key,
            "signature": self.signature,
            "sender_certificate_id": self.sender_certificate_id,
            "timestamp": self.envelope_timestamp or _utc_iso(self.created_at),
            "created_at": _utc_iso(self.created_at),
            "delivery_status": self.delivery_status,
            "sender_username": self.sender.username if self.sender else None,
        }


class RevokedCertificate(db.Model):
    __tablename__ = "revoked_certificates"
    revocation_id = db.Column(db.Integer, primary_key=True)
    certificate_id = db.Column(
        db.Integer, db.ForeignKey("certificates.certificate_id"), unique=True, nullable=False
    )
    revoked_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    reason = db.Column(db.String(128), default="unspecified")

    certificate = db.relationship("Certificate", back_populates="revocation")


class AuditEvent(db.Model):
    __tablename__ = "audit_events"
    event_id = db.Column(db.Integer, primary_key=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=True)
    event_type = db.Column(db.String(64), nullable=False)
    event_time = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    details = db.Column(db.Text, nullable=True)

    actor = db.relationship("User")
