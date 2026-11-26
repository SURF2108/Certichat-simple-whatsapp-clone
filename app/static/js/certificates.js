/**
 * certificates.js – Certificate management UI helpers.
 *
 * Uses an SPKI request with a short-lived, key-specific proof-of-possession
 * challenge. A conventional PKCS#10 CSR can also be submitted by API clients.
 *
 * The CA binds the exact submitted SPKI to the authenticated account.
 */

"use strict";

const CCCerts = window.CCCerts || {};
window.CCCerts = CCCerts;

const API = window.CC_API || {};
const TOKEN = () => sessionStorage.getItem("cc_token");
const authH  = () => ({ "Authorization": `Bearer ${TOKEN()}`, "Content-Type": "application/json" });

// ── CA certificate cache ─────────────────────────────────────────────────────

let _caCertPem = null;

async function getCACert() {
  if (_caCertPem) return _caCertPem;
  const res = await fetch("/api/pki/ca-cert");
  const data = await res.json();
  _caCertPem = data.ca_certificate_pem;
  return _caCertPem;
}

CCCerts.getCACert = getCACert;

// ── Request certificate from server ─────────────────────────────────────────

/**
 * Request a certificate by sending the public key SPKI + a proof-of-possession signature.
 * The Flask CA verifies the signature and issues an X.509 certificate.
 *
 * @param {"encryption"|"signing"} certType
 */
async function requestCertificate(certType) {
  if (!CC.keysLoaded()) throw new Error("Keys not loaded. Generate or import keys first.");

  const pubKey = certType === "encryption" ? CC.keys.encPub : CC.keys.sigPub;
  const privKey = certType === "encryption" ? CC.keys.encPriv : CC.keys.sigPriv;

  const spkiB64 = await CC.exportPublicKeyB64(pubKey);

  const challengeResponse = await fetch("/api/pki/csr/challenge", {
    method: "POST",
    headers: authH(),
    body: JSON.stringify({ cert_type: certType, spki_b64: spkiB64 }),
  });
  if (!challengeResponse.ok) {
    const err = await challengeResponse.json();
    throw new Error(err.error || "Could not create certificate challenge");
  }
  const challengeData = await challengeResponse.json();
  const challengeBytes = Uint8Array.from(
    atob(challengeData.challenge),
    character => character.charCodeAt(0)
  );
  let proofBytes;
  let challengeSignature = "";

  if (certType === "encryption") {
    proofBytes = new Uint8Array(await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privKey,
      challengeBytes
    ));
  } else {
    proofBytes = challengeBytes;
    const signature = await crypto.subtle.sign(
      { name: "RSA-PSS", saltLength: 32 },
      privKey,
      proofBytes
    );
    challengeSignature = btoa(String.fromCharCode(...new Uint8Array(signature)));
  }

  const res = await fetch("/api/pki/csr", {
    method: "POST",
    headers: authH(),
    body: JSON.stringify({
      cert_type: certType,
      spki_b64: spkiB64,
      challenge_token: challengeData.challenge_token,
      challenge_response: btoa(String.fromCharCode(...proofBytes)),
      challenge_signature: challengeSignature,
    }),
  });

  if (!res.ok) {
    const err = await res.json();
    throw new Error(err.error || "Certificate request failed");
  }
  return res.json();
}

CCCerts.requestCertificate = requestCertificate;

// ── Retrieve certificates for a user ────────────────────────────────────────

async function fetchUserCertificates(userId, certType) {
  const url = `/api/pki/certificates/${userId}` + (certType ? `?type=${certType}` : "");
  const res = await fetch(url, { headers: authH() });
  if (!res.ok) throw new Error("Could not retrieve certificates");
  return res.json();
}

CCCerts.fetchUserCertificates = fetchUserCertificates;

// ── Validate a certificate (via server endpoint) ─────────────────────────────

async function validateCertificateForUser(certPem, username, certType) {
  const res = await fetch("/api/pki/validate", {
    method: "POST",
    headers: authH(),
    body: JSON.stringify({ certificate_pem: certPem, username, cert_type: certType }),
  });
  if (!res.ok) {
    const err = await res.json();
    throw new Error(err.reason || err.error || "Certificate validation failed");
  }
  return res.json();
}

CCCerts.validateCertificateForUser = validateCertificateForUser;

// ── Extract SPKI public key from a certificate PEM ───────────────────────────
// (Server-side only approach: we ask the server for the cert, then use its SPKI)

/**
 * Parse a PEM certificate and extract the public key as a CryptoKey for
 * RSA-OAEP or RSA-PSS depending on certType.
 */
async function extractPublicKeyFromCertPem(certPem, certType) {
  // Strip PEM headers and decode DER
  const pemBody = certPem
    .replace("-----BEGIN CERTIFICATE-----", "")
    .replace("-----END CERTIFICATE-----", "")
    .replace(/\s+/g, "");
  const derBuf = Uint8Array.from(atob(pemBody), c => c.charCodeAt(0)).buffer;

  // Parse SubjectPublicKeyInfo out of the certificate using basic DER parsing.
  // For RSA certificates the SPKI is embedded in the cert structure.
  // We use a minimal ASN.1 parser to locate it.
  const spkiBuf = extractSpkiFromCertDer(derBuf);

  if (certType === "encryption") {
    return crypto.subtle.importKey(
      "spki", spkiBuf, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]
    );
  } else {
    return crypto.subtle.importKey(
      "spki", spkiBuf, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]
    );
  }
}

CCCerts.extractPublicKeyFromCertPem = extractPublicKeyFromCertPem;

/**
 * Minimal DER parser: walk TLV tree to find the SubjectPublicKeyInfo.
 * This works for RSA certificates where SPKI is a SEQUENCE inside TBSCertificate.
 */
function extractSpkiFromCertDer(derBuf) {
  const bytes = new Uint8Array(derBuf);

  function readLength(pos) {
    let len = bytes[pos];
    if (len & 0x80) {
      const numBytes = len & 0x7f;
      len = 0;
      for (let i = 0; i < numBytes; i++) len = (len << 8) | bytes[pos + 1 + i];
      return { length: len, consumed: 1 + numBytes };
    }
    return { length: len, consumed: 1 };
  }

  // Certificate ::= SEQUENCE { TBSCertificate SEQUENCE { ... SubjectPublicKeyInfo SEQUENCE ... } }
  // Walk: outer SEQUENCE -> TBSCertificate SEQUENCE -> skip version(optional), serialNumber,
  //       signature AlgID, issuer, validity, subject, then read SPKI SEQUENCE.
  let pos = 0;

  function skipTag(p) {
    p++; // tag
    const { length, consumed } = readLength(p);
    return p + consumed + length;
  }

  function enterSeq(p) {
    p++; // SEQUENCE tag 0x30
    const { consumed } = readLength(p);
    return p + consumed;
  }

  // Enter outer Certificate SEQUENCE
  pos = enterSeq(0);
  // Enter TBSCertificate SEQUENCE
  pos = enterSeq(pos);

  // Optional version [0] EXPLICIT
  if (bytes[pos] === 0xa0) pos = skipTag(pos);
  // serialNumber INTEGER
  pos = skipTag(pos);
  // signature AlgorithmIdentifier SEQUENCE
  pos = skipTag(pos);
  // issuer Name SEQUENCE
  pos = skipTag(pos);
  // validity SEQUENCE
  pos = skipTag(pos);
  // subject Name SEQUENCE
  pos = skipTag(pos);

  // Now at SubjectPublicKeyInfo SEQUENCE – capture it
  const spkiStart = pos;
  pos++;
  const { length, consumed } = readLength(pos);
  const spkiEnd = pos + consumed + length;
  return derBuf.slice(spkiStart, spkiEnd);
}

// ── Certificate details renderer ─────────────────────────────────────────────

function renderCertDetails(certPem) {
  // Decode DER
  const pemBody = certPem
    .replace("-----BEGIN CERTIFICATE-----", "")
    .replace("-----END CERTIFICATE-----", "")
    .replace(/\s+/g, "");
  return `
    <div class="cert-field">
      <div class="label">Certificate PEM</div>
      <pre class="cert-pem">${escHtml(certPem)}</pre>
    </div>
    <p class="note">
      You can inspect this certificate at
      <a href="https://www.sslshopper.com/certificate-decoder.html" target="_blank" rel="noopener">
      SSLShopper Certificate Decoder</a> or with <code>openssl x509 -in cert.pem -text -noout</code>.
    </p>`;
}

CCCerts.renderCertDetails = renderCertDetails;

function escHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
