"""
app/messaging/socket_events.py – Socket.IO event handlers
"""
from flask_socketio import join_room, leave_room, emit
from flask_jwt_extended import decode_token
from app import socketio
from app.models.user import db, Conversation, ConversationMember, User


@socketio.on("join")
def on_join(data):
    token = data.get("token", "")
    conv_id = data.get("conversation_id")
    try:
        decoded = decode_token(token)
        uid = int(decoded["sub"])
    except Exception:
        emit("error", {"message": "Unauthorized"})
        return

    user = db.session.get(User, uid)
    if not user or user.account_status != "active":
        emit("error", {"message": "Unauthorized"})
        return

    conv = Conversation.query.get(conv_id)
    if not conv:
        emit("error", {"message": "Conversation not found"})
        return
    is_member = any(m.user_id == uid for m in conv.members)
    if not is_member:
        emit("error", {"message": "Forbidden"})
        return

    room = f"conv_{conv_id}"
    join_room(room)
    emit("joined", {"room": room, "conversation_id": conv_id})


@socketio.on("leave")
def on_leave(data):
    conv_id = data.get("conversation_id")
    leave_room(f"conv_{conv_id}")
