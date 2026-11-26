"""
app/config.py – centralised configuration loaded from .env
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()


def _read_key(path: str) -> str:
    p = Path(path)
    if p.exists():
        return p.read_text()
    return ""


class Config:
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-change-me")

    # SQLAlchemy
    SQLALCHEMY_DATABASE_URI: str = os.getenv(
        "DATABASE_URI", "sqlite:///certichat.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # JWT
    JWT_ALGORITHM = "RS256"
    JWT_PRIVATE_KEY: str = _read_key(
        os.getenv("JWT_PRIVATE_KEY_PATH", "ca_private/jwt_private.pem")
    )
    JWT_PUBLIC_KEY: str = _read_key(
        os.getenv("JWT_PUBLIC_KEY_PATH", "ca_private/jwt_public.pem")
    )
    JWT_ACCESS_TOKEN_EXPIRES: int = int(
        os.getenv("JWT_ACCESS_TOKEN_EXPIRES", 3600)
    )
    JWT_TOKEN_LOCATION = ["headers"]
    JWT_HEADER_NAME = "Authorization"
    JWT_HEADER_TYPE = "Bearer"

    # CA
    CA_PRIVATE_KEY_PATH: str = os.getenv(
        "CA_PRIVATE_KEY_PATH", "ca_private/ca_private.pem"
    )
    CA_CERTIFICATE_PATH: str = os.getenv(
        "CA_CERTIFICATE_PATH", "ca_private/ca_cert.pem"
    )
    CA_CERT_VALIDITY_DAYS: int = int(os.getenv("CA_CERT_VALIDITY_DAYS", 365))
