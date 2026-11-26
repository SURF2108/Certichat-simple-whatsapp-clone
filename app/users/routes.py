"""
app/users/routes.py – user search and profile endpoints
"""
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from app.models.user import User

users_bp = Blueprint("users", __name__)


@users_bp.route("", methods=["GET"])
@jwt_required()
def search_users():
    q = (request.args.get("q") or "").strip()
    if not q:
        users = User.query.filter_by(account_status="active").limit(50).all()
    else:
        users = (
            User.query.filter(
                User.username.ilike(f"%{q}%"),
                User.account_status == "active",
            )
            .limit(20)
            .all()
        )
    return jsonify([u.to_public_dict() for u in users]), 200


@users_bp.route("/<int:user_id>", methods=["GET"])
@jwt_required()
def get_user(user_id):
    user = User.query.get_or_404(user_id)
    return jsonify(user.to_public_dict()), 200
