"""
app/pki/validation.py – certificate validation helpers
"""
import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding


def validate_certificate(
    cert_pem: str,
    ca_cert_pem: str,
    expected_username: str = None,
    expected_cert_type: str = None,
) -> dict:
    """
    Returns {"valid": bool, "reason": str, "cert": Certificate | None}
    Checks:
      - CA signature
      - Validity period
      - Subject CN matches expected_username (if provided)
      - Key usage matches expected_cert_type (if provided)
    Does NOT check revocation (caller must do that against DB).
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode())
    except Exception as e:
        return {"valid": False, "reason": f"Parse error: {e}", "cert": None}

    if cert.issuer != ca_cert.subject:
        return {"valid": False, "reason": "Certificate issuer does not match the trusted CA", "cert": cert}

    # Verify CA signature
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        return {"valid": False, "reason": "CA signature invalid", "cert": cert}
    except Exception as e:
        return {"valid": False, "reason": f"Signature check error: {e}", "cert": cert}

    # Validity period
    now = datetime.datetime.now(datetime.timezone.utc)
    if now < cert.not_valid_before_utc:
        return {"valid": False, "reason": "Certificate not yet valid", "cert": cert}
    if now > cert.not_valid_after_utc:
        return {"valid": False, "reason": "Certificate expired", "cert": cert}

    # Subject CN
    if expected_username:
        try:
            cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
            if cn != expected_username:
                return {
                    "valid": False,
                    "reason": f"CN mismatch: got '{cn}', expected '{expected_username}'",
                    "cert": cert,
                }
        except (IndexError, Exception) as e:
            return {"valid": False, "reason": f"CN read error: {e}", "cert": cert}

    if expected_cert_type:
        try:
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if constraints.ca:
                return {"valid": False, "reason": "End-entity certificate required", "cert": cert}
            if expected_cert_type == "encryption" and not usage.key_encipherment:
                return {"valid": False, "reason": "Certificate is not valid for encryption", "cert": cert}
            if expected_cert_type == "signing" and not usage.digital_signature:
                return {"valid": False, "reason": "Certificate is not valid for signing", "cert": cert}
        except x509.ExtensionNotFound:
            return {"valid": False, "reason": "Certificate is missing required key usage", "cert": cert}

    return {"valid": True, "reason": "OK", "cert": cert}
