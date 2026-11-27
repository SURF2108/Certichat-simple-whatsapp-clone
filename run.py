"""
CertiChat – run.py
Bootstraps the CA and JWT keys on first run, then starts the Flask app.
"""
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

CA_PRIVATE_KEY_PATH = os.getenv("CA_PRIVATE_KEY_PATH", "ca_private/ca_private.pem")
CA_CERTIFICATE_PATH = os.getenv("CA_CERTIFICATE_PATH", "ca_private/ca_cert.pem")
JWT_PRIVATE_KEY_PATH = os.getenv("JWT_PRIVATE_KEY_PATH", "ca_private/jwt_private.pem")
JWT_PUBLIC_KEY_PATH = os.getenv("JWT_PUBLIC_KEY_PATH", "ca_private/jwt_public.pem")


def _bootstrap_keys() -> None:
    """Generate CA root certificate and JWT RS256 key pair if absent."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime

    for key_path in (CA_PRIVATE_KEY_PATH, CA_CERTIFICATE_PATH, JWT_PRIVATE_KEY_PATH, JWT_PUBLIC_KEY_PATH):
        parent_dir = Path(key_path).parent
        parent_dir.mkdir(parents=True, exist_ok=True)
        try:
            parent_dir.chmod(0o700)
        except PermissionError:
            pass


    # --- JWT signing key pair ---
    if not Path(JWT_PRIVATE_KEY_PATH).exists():
        print("[bootstrap] Generating JWT RS256 signing key pair …")
        jwt_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(JWT_PRIVATE_KEY_PATH, "wb") as f:
            f.write(jwt_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
        with open(JWT_PUBLIC_KEY_PATH, "wb") as f:
            f.write(jwt_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
        os.chmod(JWT_PRIVATE_KEY_PATH, 0o600)
        print(f"[bootstrap] JWT keys written to {JWT_PRIVATE_KEY_PATH} / {JWT_PUBLIC_KEY_PATH}")

    # --- CA key and self-signed root certificate ---
    if not Path(CA_PRIVATE_KEY_PATH).exists():
        print("[bootstrap] Generating CA RSA key pair and self-signed root certificate …")
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        with open(CA_PRIVATE_KEY_PATH, "wb") as f:
            f.write(ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
        os.chmod(CA_PRIVATE_KEY_PATH, 0o600)

        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertiChat CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "CertiChat Root CA"),
        ])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        with open(CA_CERTIFICATE_PATH, "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
        print(f"[bootstrap] CA cert written to {CA_CERTIFICATE_PATH}")

    for private_key_path in (JWT_PRIVATE_KEY_PATH, CA_PRIVATE_KEY_PATH):
        path = Path(private_key_path)
        if path.exists():
            try:
                path.chmod(0o600)
            except PermissionError:
                pass


if __name__ == "__main__":
    _bootstrap_keys()
    from app import create_app, socketio
    app = create_app()
    with app.app_context():
        from app.models.user import db
        from app.migrations import migrate_schema
        db.create_all()
        migrate_schema()
    port = int(os.getenv("PORT", 5000))
    print(f"[run] Starting CertiChat on http://127.0.0.1:{port}")
    socketio.run(
        app,
        host="127.0.0.1",
        port=port,
        debug=os.getenv("FLASK_DEBUG", "0") == "1",
        allow_unsafe_werkzeug=False,
    )
