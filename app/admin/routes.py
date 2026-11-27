"""
app/admin/routes.py – admin dashboard (HTML + JSON API)
Requires JWT with is_admin=True claim.
"""
from flask import Blueprint, request, jsonify, current_app, send_from_directory
from flask_jwt_extended import jwt_required, get_jwt

from app.models.user import db, User, Certificate, AuditEvent, RevokedCertificate, _utc_iso

admin_bp = Blueprint("admin", __name__)


def _require_admin():
    claims = get_jwt()
    if not claims.get("is_admin"):
        return jsonify(error="Admin access required"), 403
    return None


# ── Dashboard HTML ──────────────────────────────────────────────────────────

@admin_bp.route("/")
def dashboard():
    return send_from_directory(current_app.static_folder, "dist/index.html")


# ── User management ─────────────────────────────────────────────────────────

@admin_bp.route("/api/users", methods=["GET"])
@jwt_required()
def list_users():
    err = _require_admin()
    if err:
        return err
    users = User.query.order_by(User.created_at.desc()).all()
    return jsonify([u.to_public_dict() for u in users]), 200


@admin_bp.route("/api/users/<int:uid>/disable", methods=["POST"])
@jwt_required()
def disable_user(uid):
    err = _require_admin()
    if err:
        return err
    user = User.query.get_or_404(uid)
    user.account_status = "disabled"
    db.session.commit()
    return jsonify(message="User disabled"), 200


# ── Certificate management ───────────────────────────────────────────────────

@admin_bp.route("/api/certificates", methods=["GET"])
@jwt_required()
def list_certs():
    err = _require_admin()
    if err:
        return err
    certs = Certificate.query.order_by(Certificate.issued_at.desc()).all()
    return jsonify([c.to_dict(include_pem=False) for c in certs]), 200


# ── Audit log ────────────────────────────────────────────────────────────────

@admin_bp.route("/api/audit", methods=["GET"])
@jwt_required()
def audit_log():
    err = _require_admin()
    if err:
        return err
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        return jsonify(error="limit must be an integer between 1 and 500"), 400
    if not 1 <= limit <= 500:
        return jsonify(error="limit must be an integer between 1 and 500"), 400
    events = (
        AuditEvent.query.order_by(AuditEvent.event_time.desc()).limit(limit).all()
    )
    return jsonify([
        {
            "event_id": e.event_id,
            "actor_user_id": e.actor_user_id,
            "event_type": e.event_type,
            "event_time": _utc_iso(e.event_time),
            "details": e.details,
        }
        for e in events
    ]), 200
