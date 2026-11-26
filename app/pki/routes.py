"""
app/pki/routes.py – CSR submission, certificate retrieval, revocation, CRL
"""
from flask import Blueprint, request, jsonify, current_app, Response
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt

from cryptography import x509
from cryptography.hazmat.primitives import serialization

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

@pki_bp.route("/csr", methods=["POST"])
@jwt_required()
def submit_csr():
    """
    Accept either:
      (a) a traditional PKCS#10 CSR PEM via `csr_pem`, OR
      (b) an SPKI-based "simplified CSR" via `spki_b64` + `challenge` + `challenge_signature` + `sig_spki`
          (semester-project simplification when the client lacks pkijs).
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

    # ── Mode (b): SPKI + proof-of-possession ───────────────────────────────
    else:
        import base64
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
        from cryptography.hazmat.primitives import hashes as h_mod
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        spki_b64 = data.get("spki_b64", "")
        challenge = data.get("challenge", "")
        challenge_sig_b64 = data.get("challenge_signature", "")
        sig_spki_b64 = data.get("sig_spki", "")

        if not spki_b64 or not challenge or not challenge_sig_b64 or not sig_spki_b64:
            return jsonify(error="Provide csr_pem OR (spki_b64, challenge, challenge_signature, sig_spki)"), 400

        # Verify challenge is recent and matches username
        import json as _json
        try:
            challenge_data = _json.loads(challenge)
            assert challenge_data["username"] == user.username
            assert challenge_data["cert_type"] == cert_type
            ts = challenge_data.get("ts", 0)
            import time
            if abs(time.time() * 1000 - ts) > 5 * 60 * 1000:
                return jsonify(error="Challenge timestamp too old"), 400
        except (ValueError, KeyError, AssertionError) as e:
            return jsonify(error=f"Invalid challenge: {e}"), 400

        # Load the signing SPKI to verify the proof-of-possession signature
        try:
            sig_spki_der = base64.b64decode(sig_spki_b64)
            sig_public_key = load_der_public_key(sig_spki_der)
        except Exception as e:
            return jsonify(error=f"Invalid sig_spki: {e}"), 400

        try:
            sig_bytes = base64.b64decode(challenge_sig_b64)
            sig_public_key.verify(
                sig_bytes,
                challenge.encode("utf-8"),
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(h_mod.SHA256()),
                    salt_length=32,
                ),
                h_mod.SHA256(),
            )
        except Exception:
            return jsonify(error="Proof-of-possession signature verification failed"), 400

        # Load the requested public key
        try:
            spki_der = base64.b64decode(spki_b64)
            public_key = load_der_public_key(spki_der)
        except Exception as e:
            return jsonify(error=f"Invalid spki_b64: {e}"), 400

        # Build a synthetic CSR from the public key (CA will sign this)
        from cryptography.x509.oid import NameOID as _NameOID
        from cryptography.hazmat.primitives import hashes as _hashes
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(_NameOID.COMMON_NAME, user.username),
                x509.NameAttribute(_NameOID.ORGANIZATION_NAME, "CertiChat"),
            ]))
            .sign(
                # We need a private key to sign the synthetic CSR; use a throw-away key
                # since the proof-of-possession was already verified above.
                _make_ephemeral_rsa_key(),
                _hashes.SHA256(),
            )
        )
        # Override the CSR public key by patching public_key reference used in issue_certificate
        # We pass the real public key directly to our modified issue_certificate call below.
        # (We bypass the csr entirely for the key)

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


def _make_ephemeral_rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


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
    expected_username = data.get("username")

    ca_pem = get_ca_cert_pem(current_app.config["CA_CERTIFICATE_PATH"])
    result = validate_certificate(cert_pem, ca_pem, expected_username)

    if not result["valid"]:
        return jsonify(valid=False, reason=result["reason"]), 200

    # Also check revocation in DB
    if result["cert"]:
        serial_hex = format(result["cert"].serial_number, "x")
        db_cert = Certificate.query.filter_by(serial_number=serial_hex).first()
        if db_cert and db_cert.status == "revoked":
            return jsonify(valid=False, reason="Certificate has been revoked"), 200

    return jsonify(valid=True, reason="Certificate is valid"), 200
