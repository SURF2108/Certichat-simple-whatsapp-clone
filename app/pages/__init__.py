"""
app/pages/__init__.py – page-level routes serving HTML templates
"""
from flask import Blueprint, current_app, send_from_directory

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
@pages_bp.route("/login")
@pages_bp.route("/register")
@pages_bp.route("/chat")
def index():
    return send_from_directory(current_app.static_folder, "dist/index.html")
