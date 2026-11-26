"""
app/pki/routes.py – CSR submission, certificate retrieval, revocation, CRL
"""
import base64
import hashlib
import hmac
import secrets
from datetime import timedelta

from flask import Blueprint, request, jsonify, current_app, Response
from flask_jwt_extended import (
    create_access_token,
    decode_token,
    jwt_required,
    get_jwt_identity,
    get_jwt,
)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.models.user import db, User, Certificate, RevokedCertificate, AuditEvent
from app.pki.ca import issue_certificate, get_ca_cert_pem, build_crl_pem
from app.pki.validation import validate_certificate
import datetime

pki_bp = Blueprint("pki", __name__)


def _require_admin():
    claims = get_jwt()
    if not claims.get("is_admin"):
        return jsonify(error="Admin access required"), 403
    return None


# ── CA root certificate (public, no auth needed) ────────────────────────────

@pki_bp.route("/ca-cert", methods=["GET"])
def ca_cert():
    path = current_app.config["CA_CERTIFICATE_PATH"]
    pem = get_ca_cert_pem(path)
    return jsonify(ca_certificate_pem=pem), 200


@pki_bp.route("/crl", methods=["GET"])
def crl():
    revoked = RevokedCertificate.query.join(Certificate).all()
    serials = [r.certificate.serial_number for r in revoked]
    pem = build_crl_pem(
        current_app.config["CA_PRIVATE_KEY_PATH"],
        current_app.config["CA_CERTIFICATE_PATH"],
        serials,
    )
    return Response(pem, mimetype="application/x-pem-file")


# ── CSR submission ───────────────────────────────────────────────────────────

@pki_bp.route("/csr/challenge", methods=["POST"])
@jwt_required()
def create_csr_challenge():
    """Create a short-lived proof-of-possession challenge for an SPKI request."""
    data = request.get_json(silent=True) or {}
    cert_type = (data.get("cert_type") or "").strip().lower()
    spki_b64 = data.get("spki_b64", "")
    if cert_type not in ("encryption", "signing") or not spki_b64:
        return jsonify(error="cert_type and spki_b64 are required"), 400

    try:
        spki_der = base64.b64decode(spki_b64, validate=True)
        public_key = serialization.load_der_public_key(spki_der)
    except Exception:
        return jsonify(error="Invalid public key"), 400
    if not isinstance(public_key, RSAPublicKey) or public_key.key_size < 2048:
        return jsonify(error="A 2048-bit or stronger RSA public key is required"), 400

    challenge = secrets.token_bytes(32)
    challenge_token = create_access_token(
        identity=get_jwt_identity(),
        expires_delta=timedelta(minutes=5),
        additional_claims={
            "purpose": "csr-pop",
            "cert_type": cert_type,
            "spki_sha256": hashlib.sha256(spki_der).hexdigest(),
            "challenge_sha256": hashlib.sha256(challenge).hexdigest(),
        },
    )

    if cert_type == "encryption":
        challenge_value = public_key.encrypt(
            challenge,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    else:
        challenge_value = challenge

    return jsonify(
        challenge_token=challenge_token,
        challenge=base64.b64encode(challenge_value).decode("ascii"),
    ), 200


@pki_bp.route("/csr", methods=["POST"])
@jwt_required()
def submit_csr():
    """
    Accept either a signed PKCS#10 CSR or an SPKI plus a short-lived,
    key-specific proof-of-possession challenge.
    """
    uid = int(get_jwt_identity())
    user = User.query.get_or_404(uid)

    data = request.get_json(silent=True) or {}
    cert_type = (data.get("cert_type") or "").strip().lower()

    if cert_type not in ("encryption", "signing"):
        return jsonify(error="cert_type must be 'encryption' or 'signing'"), 400

    # ── Mode (a): traditional PKCS#10 CSR ──────────────────────────────────
    csr_pem = (data.get("csr_pem") or "").strip()
    if csr_pem:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except Exception as e:
            return jsonify(error=f"Invalid CSR PEM: {e}"), 400

        if not csr.is_signature_valid:
            return jsonify(error="CSR signature invalid"), 400

        try:
            cn = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
        except IndexError:
            return jsonify(error="CSR must include a Common Name"), 400
        if cn != user.username:
            return jsonify(error=f"CSR CN '{cn}' does not match account '{user.username}'"), 403

        public_key = csr.public_key()
        if not isinstance(public_key, RSAPublicKey) or public_key.key_size < 2048:
            return jsonify(error="A 2048-bit or stronger RSA public key is required"), 400

    # ── Mode (b): SPKI + proof-of-possession ───────────────────────────────
    else:
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        spki_b64 = data.get("spki_b64", "")
        challenge_token = data.get("challenge_token", "")
        challenge_response_b64 = data.get("challenge_response", "")
        challenge_sig_b64 = data.get("challenge_signature", "")
        if not spki_b64 or not challenge_token or not challenge_response_b64:
            return jsonify(error="Provide csr_pem OR (spki_b64, challenge_token, challenge_response)"), 400

        try:
            spki_der = base64.b64decode(spki_b64, validate=True)
            public_key = load_der_public_key(spki_der)
            challenge_response = base64.b64decode(
                challenge_response_b64, validate=True
            )
            claims = decode_token(challenge_token)
        except Exception:
            return jsonify(error="Invalid public key or proof-of-possession challenge"), 400
        if not isinstance(public_key, RSAPublicKey) or public_key.key_size < 2048:
            return jsonify(error="A 2048-bit or stronger RSA public key is required"), 400

        if (
            claims.get("purpose") != "csr-pop"
            or claims.get("sub") != str(uid)
            or claims.get("cert_type") != cert_type
            or not hmac.compare_digest(
                claims.get("spki_sha256", ""),
                hashlib.sha256(spki_der).hexdigest(),
            )
            or not hmac.compare_digest(
                claims.get("challenge_sha256", ""),
                hashlib.sha256(challenge_response).hexdigest(),
            )
        ):
            return jsonify(error="Proof-of-possession challenge is invalid or expired"), 400

        if cert_type == "signing":
            try:
                sig_bytes = base64.b64decode(challenge_sig_b64, validate=True)
                public_key.verify(
                    sig_bytes,
                    challenge_response,
                    asym_padding.PSS(
                        mgf=asym_padding.MGF1(hashes.SHA256()),
                        salt_length=32,
                    ),
                    hashes.SHA256(),
                )
            except Exception:
                return jsonify(error="Proof-of-possession signature verification failed"), 400

    # ── Revoke existing cert of same type ───────────────────────────────────
    existing = Certificate.query.filter_by(
        user_id=uid, certificate_type=cert_type, status="valid"
    ).first()
    if existing:
        existing.status = "revoked"
        rev = RevokedCertificate(certificate_id=existing.certificate_id, reason="superseded")
        db.session.add(rev)

    # ── Issue certificate ───────────────────────────────────────────────────
    validity_days = current_app.config["CA_CERT_VALIDITY_DAYS"]

    # For mode (b) we have `public_key` directly; for mode (a) csr.public_key() is used inside ca.py
    if csr_pem:
        cert = issue_certificate(
            csr, cert_type, user.username, validity_days,
            current_app.config["CA_PRIVATE_KEY_PATH"],
            current_app.config["CA_CERTIFICATE_PATH"],
        )
    else:
        cert = _issue_certificate_from_key(
            public_key, cert_type, user.username, validity_days,
            current_app.config["CA_PRIVATE_KEY_PATH"],
            current_app.config["CA_CERTIFICATE_PATH"],
        )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    serial_hex = format(cert.serial_number, "x")
    expires_at = cert.not_valid_after_utc

    db_cert = Certificate(
        user_id=uid,
        certificate_pem=cert_pem,
        certificate_type=cert_type,
        serial_number=serial_hex,
        expires_at=expires_at,
        status="valid",
    )
    db.session.add(db_cert)

    ev = AuditEvent(actor_user_id=uid, event_type="cert_issued",
                    details=f"type={cert_type} serial={serial_hex}")
    db.session.add(ev)
    db.session.commit()

    return jsonify(
        message="Certificate issued",
        certificate_pem=cert_pem,
        certificate_id=db_cert.certificate_id,
        serial_number=serial_hex,
        expires_at=expires_at.isoformat(),
    ), 201


def _issue_certificate_from_key(public_key, cert_type, username, validity_days,
                                 ca_key_path, ca_cert_path):
    """Issue a cert directly from a CryptoKey (bypassing CSR for the SPKI flow)."""
    import datetime
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

    with open(ca_key_path, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertiChat"),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.PSEUDONYM, cert_type),
    ])

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )

    if cert_type == "encryption":
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=True, data_encipherment=True,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ), critical=True,
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
    else:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ), critical=True,
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)

    return builder.sign(ca_key, hashes.SHA256())


# ── Retrieve certificates ────────────────────────────────────────────────────

@pki_bp.route("/certificates/<int:user_id>", methods=["GET"])
@jwt_required()
def get_certificates(user_id):
    cert_type = request.args.get("type")
    q = Certificate.query.filter_by(user_id=user_id, status="valid")
    if cert_type:
        q = q.filter_by(certificate_type=cert_type)
    certs = q.order_by(Certificate.issued_at.desc()).all()
    return jsonify([c.to_dict() for c in certs]), 200


@pki_bp.route("/certificates/<int:cert_id>/status", methods=["GET"])
def cert_status(cert_id):
    cert = Certificate.query.get_or_404(cert_id)
    # Auto-expire if past expiry date
    now = datetime.datetime.now(datetime.timezone.utc)
    if cert.status == "valid" and cert.expires_at.replace(tzinfo=datetime.timezone.utc) < now:
        cert.status = "expired"
        db.session.commit()
    return jsonify(cert.to_dict(include_pem=False)), 200


# ── Revocation (admin only) ──────────────────────────────────────────────────

@pki_bp.route("/certificates/<int:cert_id>/revoke", methods=["POST"])
@jwt_required()
def revoke_certificate(cert_id):
    err = _require_admin()
    if err:
        return err

    cert = Certificate.query.get_or_404(cert_id)
    if cert.status == "revoked":
        return jsonify(error="Already revoked"), 409

    data = request.get_json(silent=True) or {}
    reason = data.get("reason", "admin_revoked")

    cert.status = "revoked"
    rev = RevokedCertificate(certificate_id=cert_id, reason=reason)
    db.session.add(rev)

    actor_id = int(get_jwt_identity())
    ev = AuditEvent(actor_user_id=actor_id, event_type="cert_revoked",
                    details=f"cert_id={cert_id} reason={reason}")
    db.session.add(ev)
    db.session.commit()

    return jsonify(message="Certificate revoked", certificate_id=cert_id), 200


# ── Validate a certificate PEM (helper for clients) ─────────────────────────

@pki_bp.route("/validate", methods=["POST"])
@jwt_required()
def validate_cert():
    data = request.get_json(silent=True) or {}
    cert_pem = data.get("certificate_pem", "")
    cert_type = data.get("cert_type", "")
    if cert_type not in ("encryption", "signing"):
        return jsonify(valid=False, reason="cert_type must be 'encryption' or 'signing'"), 400

    ca_pem = get_ca_cert_pem(current_app.config["CA_CERTIFICATE_PATH"])
    parsed = None
    try:
        parsed = x509.load_pem_x509_certificate(cert_pem.encode())
    except Exception:
        return jsonify(valid=False, reason="Invalid certificate"), 200
    serial_hex = format(parsed.serial_number, "x")
    db_cert = Certificate.query.filter_by(serial_number=serial_hex).first()
    if not db_cert or db_cert.status != "valid" or db_cert.certificate_type != cert_type:
        return jsonify(valid=False, reason="Certificate is unknown, revoked, or not valid for this purpose"), 200
    if cert_pem.strip() != db_cert.certificate_pem.strip():
        return jsonify(valid=False, reason="Certificate does not match the issued record"), 200

    owner = User.query.get_or_404(db_cert.user_id)
    requested_username = data.get("username")
    if requested_username and requested_username != owner.username:
        return jsonify(valid=False, reason="Certificate owner does not match the requested user"), 200

    result = validate_certificate(
        cert_pem,
        ca_pem,
        expected_username=owner.username,
        expected_cert_type=cert_type,
    )

    if not result["valid"]:
        return jsonify(valid=False, reason=result["reason"]), 200

    return jsonify(valid=True, reason="Certificate is valid"), 200
