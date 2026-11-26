"""
app/messaging/routes.py – conversation and message REST API
"""
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity

from app.models.user import (
    db, User, Conversation, ConversationMember, Message, Certificate, AuditEvent
)

messaging_bp = Blueprint("messaging", __name__)


def _is_member(conv: Conversation, uid: int) -> bool:
    return any(m.user_id == uid for m in conv.members)


# ── Conversations ─────────────────────────────────────────────────────────────

@messaging_bp.route("", methods=["POST"])
@jwt_required()
def create_conversation():
    uid = int(get_jwt_identity())
    data = request.get_json(silent=True) or {}
    other_id = data.get("other_user_id")
    if not other_id:
        return jsonify(error="other_user_id required"), 400

    other = User.query.get(other_id)
    if not other or other.account_status != "active":
        return jsonify(error="User not found"), 404

    # Check if conversation already exists between these two users
    existing = (
        db.session.query(Conversation)
        .join(ConversationMember, ConversationMember.conversation_id == Conversation.conversation_id)
        .filter(ConversationMember.user_id == uid)
        .all()
    )
    for conv in existing:
        member_ids = {m.user_id for m in conv.members}
        if member_ids == {uid, other_id}:
            return jsonify(_conv_dict(conv, uid)), 200

    conv = Conversation()
    db.session.add(conv)
    db.session.flush()
    db.session.add(ConversationMember(conversation_id=conv.conversation_id, user_id=uid))
    db.session.add(ConversationMember(conversation_id=conv.conversation_id, user_id=other_id))
    db.session.commit()
    return jsonify(_conv_dict(conv, uid)), 201


@messaging_bp.route("", methods=["GET"])
@jwt_required()
def list_conversations():
    uid = int(get_jwt_identity())
    memberships = ConversationMember.query.filter_by(user_id=uid).all()
    result = []
    for m in memberships:
        conv = m.conversation
        result.append(_conv_dict(conv, uid))
    result.sort(key=lambda c: c["last_message_at"] or "", reverse=True)
    return jsonify(result), 200


def _conv_dict(conv: Conversation, current_uid: int) -> dict:
    other_member = next(
        (m for m in conv.members if m.user_id != current_uid), None
    )
    last_msg = (
        Message.query.filter_by(conversation_id=conv.conversation_id)
        .order_by(Message.created_at.desc())
        .first()
    )
    return {
        "conversation_id": conv.conversation_id,
        "created_at": conv.created_at.isoformat(),
        "other_user": other_member.user.to_public_dict() if other_member else None,
        "last_message_at": last_msg.created_at.isoformat() if last_msg else None,
        "unread_count": Message.query.filter_by(
            conversation_id=conv.conversation_id,
            recipient_id=current_uid,
            delivery_status="pending",
        ).count(),
    }


# ── Messages ─────────────────────────────────────────────────────────────────

@messaging_bp.route("/<int:conv_id>/messages", methods=["GET"])
@jwt_required()
def get_messages(conv_id: int):
    uid = int(get_jwt_identity())
    conv = Conversation.query.get_or_404(conv_id)
    if not _is_member(conv, uid):
        return jsonify(error="Forbidden"), 403

    since = request.args.get("since")
    q = Message.query.filter_by(conversation_id=conv_id).order_by(Message.created_at.asc())
    if since:
        from datetime import datetime, timezone
        try:
            since_dt = datetime.fromisoformat(since)
            q = q.filter(Message.created_at > since_dt)
        except ValueError:
            pass

    msgs = q.all()
    # Mark pending messages as delivered
    for msg in msgs:
        if msg.recipient_id == uid and msg.delivery_status == "pending":
            msg.delivery_status = "delivered"
    db.session.commit()
    return jsonify([m.to_dict() for m in msgs]), 200


@messaging_bp.route("/<int:conv_id>/messages", methods=["POST"])
@jwt_required()
def send_message(conv_id: int):
    uid = int(get_jwt_identity())
    conv = Conversation.query.get_or_404(conv_id)
    if not _is_member(conv, uid):
        return jsonify(error="Forbidden"), 403

    data = request.get_json(silent=True) or {}
    required = ["recipient_id", "ciphertext", "nonce", "encrypted_aes_key", "signature"]
    for field in required:
        if not data.get(field):
            return jsonify(error=f"Missing field: {field}"), 400

    recipient_id = data["recipient_id"]
    if not _is_member(conv, recipient_id):
        return jsonify(error="Recipient not in conversation"), 403

    # Optionally attach sender certificate ID
    sender_cert_id = data.get("sender_certificate_id")
    if sender_cert_id:
        cert = Certificate.query.filter_by(
            certificate_id=sender_cert_id, user_id=uid, status="valid"
        ).first()
        if not cert:
            sender_cert_id = None

    msg = Message(
        conversation_id=conv_id,
        sender_id=uid,
        recipient_id=recipient_id,
        ciphertext=data["ciphertext"],
        nonce=data["nonce"],
        encrypted_aes_key=data["encrypted_aes_key"],
        signature=data["signature"],
        sender_certificate_id=sender_cert_id,
    )
    db.session.add(msg)

    ev = AuditEvent(actor_user_id=uid, event_type="msg_sent",
                    details=f"conv={conv_id} recipient={recipient_id}")
    db.session.add(ev)
    db.session.commit()

    # Emit via Socket.IO
    from app import socketio
    socketio.emit(
        "new_message",
        msg.to_dict(),
        room=f"conv_{conv_id}",
    )

    return jsonify(msg.to_dict()), 201
