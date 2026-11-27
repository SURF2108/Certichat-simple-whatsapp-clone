/**
 * crypto.js – Client-side cryptographic operations using Web Crypto API.
 *
 * Key storage strategy:
 *   - CryptoKey objects are stored in-memory in the CC.keys object for the session.
 *   - Encrypted key blobs (passphrase-protected via PBKDF2 + AES-GCM) are
 *     persisted to localStorage as JSON.
 *   - Private keys NEVER leave the browser in plaintext.
 *
 * Algorithms used:
 *   Encryption key pair : RSA-OAEP / SHA-256 / 2048-bit
 *   Signing  key pair   : RSA-PSS  / SHA-256 / 2048-bit
 *   AES message encrypt : AES-GCM  / 256-bit
 *   KDF for key export  : PBKDF2   / SHA-256 / 250000 iterations
 */

"use strict";

const CC = window.CC || {};
window.CC = CC;

CC.keys = {
  encPriv: null,   // CryptoKey – RSA-OAEP private
  encPub: null,   // CryptoKey – RSA-OAEP public
  sigPriv: null,   // CryptoKey – RSA-PSS private
  sigPub: null,   // CryptoKey – RSA-PSS public
};

// ── Utility helpers ─────────────────────────────────────────────────────────

function buf2b64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}

function b64toBuf(b64) {
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function strToBytes(str) {
  return new TextEncoder().encode(str);
}

function bytesToStr(buf) {
  return new TextDecoder().decode(buf);
}

/** SHA-256 fingerprint of a public key (SPKI, returned as hex). */
async function publicKeyFingerprint(cryptoKey) {
  const spki = await crypto.subtle.exportKey("spki", cryptoKey);
  const digest = await crypto.subtle.digest("SHA-256", spki);
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join(":");
}

CC.publicKeyFingerprint = publicKeyFingerprint;

// ── Key generation ───────────────────────────────────────────────────────────

/**
 * Generate both RSA key pairs and store them in CC.keys.
 * Also saves encrypted blobs to localStorage.
 */
async function generateKeyPairs(passphrase) {
  const [encPair, sigPair] = await Promise.all([
    crypto.subtle.generateKey(
      {
        name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true, ["encrypt", "decrypt"]
    ),
    crypto.subtle.generateKey(
      {
        name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true, ["sign", "verify"]
    ),
  ]);

  CC.keys.encPriv = encPair.privateKey;
  CC.keys.encPub = encPair.publicKey;
  CC.keys.sigPriv = sigPair.privateKey;
  CC.keys.sigPub = sigPair.publicKey;

  await exportAndSaveKeys(passphrase);

  const fp = await publicKeyFingerprint(encPair.publicKey);
  return { encFingerprint: fp, sigFingerprint: await publicKeyFingerprint(sigPair.publicKey) };
}

CC.generateKeyPairs = generateKeyPairs;

// ── Key export (passphrase-protected) ───────────────────────────────────────

async function exportAndSaveKeys(passphrase) {
  const username = sessionStorage.getItem("cc_username");
  const [encPrivJwk, encPubJwk, sigPrivJwk, sigPubJwk] = await Promise.all([
    crypto.subtle.exportKey("jwk", CC.keys.encPriv),
    crypto.subtle.exportKey("jwk", CC.keys.encPub),
    crypto.subtle.exportKey("jwk", CC.keys.sigPriv),
    crypto.subtle.exportKey("jwk", CC.keys.sigPub),
  ]);

  const plaintext = strToBytes(JSON.stringify({ encPrivJwk, sigPrivJwk }));
  const encrypted = await encryptWithPassphrase(plaintext, passphrase);

  const blob = {
    version: 1,
    username,
    encPubJwk,
    sigPubJwk,
    encryptedPrivate: encrypted,
  };
  localStorage.setItem(`cc_keys_${username}`, JSON.stringify(blob));
}

CC.exportAndSaveKeys = exportAndSaveKeys;

// ── Key import (passphrase-protected) ───────────────────────────────────────

async function loadKeysFromStorage(passphrase) {
  const username = sessionStorage.getItem("cc_username");
  const raw = localStorage.getItem(`cc_keys_${username}`);
  if (!raw) throw new Error("No saved keys found for this user.");

  const blob = JSON.parse(raw);
  const decrypted = await decryptWithPassphrase(blob.encryptedPrivate, passphrase);
  const { encPrivJwk, sigPrivJwk } = JSON.parse(bytesToStr(decrypted));

  const [encPriv, encPub, sigPriv, sigPub] = await Promise.all([
    crypto.subtle.importKey("jwk", encPrivJwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]),
    crypto.subtle.importKey("jwk", blob.encPubJwk, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]),
    crypto.subtle.importKey("jwk", sigPrivJwk, { name: "RSA-PSS", hash: "SHA-256" }, false, ["sign"]),
    crypto.subtle.importKey("jwk", blob.sigPubJwk, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]),
  ]);

  CC.keys.encPriv = encPriv;
  CC.keys.encPub = encPub;
  CC.keys.sigPriv = sigPriv;
  CC.keys.sigPub = sigPub;
  return true;
}

CC.loadKeysFromStorage = loadKeysFromStorage;

function hasStoredKeys() {
  const username = sessionStorage.getItem("cc_username");
  return !!localStorage.getItem(`cc_keys_${username}`);
}
CC.hasStoredKeys = hasStoredKeys;

// ── Passphrase-based encryption (PBKDF2 + AES-GCM) ─────────────────────────

async function deriveKey(passphrase, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", strToBytes(passphrase), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false, ["encrypt", "decrypt"]
  );
}

async function encryptWithPassphrase(plainBytes, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plainBytes);
  return { salt: buf2b64(salt), nonce: buf2b64(nonce), ct: buf2b64(ct) };
}

async function decryptWithPassphrase(blob, passphrase) {
  const salt = b64toBuf(blob.salt);
  const nonce = b64toBuf(blob.nonce);
  const ct = b64toBuf(blob.ct);
  const key = await deriveKey(passphrase, salt);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ct);
}

// ── Message encryption (AES-256-GCM + RSA-OAEP key wrapping) ───────────────

/**
 * Encrypt a plaintext string for a recipient.
 * @param {string} plaintext
 * @param {CryptoKey} recipientEncPublicKey  RSA-OAEP public key
 * @returns {{ ciphertext, nonce, encryptedAesKey }}  all base64-encoded
 */
async function encryptMessage(plaintext, recipientEncPublicKey) {
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    aesKey,
    strToBytes(plaintext)
  );

  const rawAes = await crypto.subtle.exportKey("raw", aesKey);
  const wrappedAes = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    recipientEncPublicKey,
    rawAes
  );
  let senderWrappedAes = null;
  if (CC.keys.encPub) {
    const senderBuf = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      CC.keys.encPub,
      rawAes
    );
    senderWrappedAes = buf2b64(senderBuf);
  }

  return {
    ciphertext: buf2b64(cipherBuf),
    nonce: buf2b64(nonce),
    encryptedAesKey: buf2b64(wrappedAes),
    senderEncryptedAesKey: senderWrappedAes,
  };
}

CC.encryptMessage = encryptMessage;

/**
 * Decrypt an incoming message package.
 * @returns {string} plaintext
 */
async function decryptMessage(ciphertext_b64, nonce_b64, encryptedAesKey_b64) {
  const rawAes = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    CC.keys.encPriv,
    b64toBuf(encryptedAesKey_b64)
  );
  const aesKey = await crypto.subtle.importKey(
    "raw", rawAes, { name: "AES-GCM" }, true, ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64toBuf(nonce_b64) },
    aesKey,
    b64toBuf(ciphertext_b64)
  );
  return bytesToStr(plainBuf);
}

CC.decryptMessage = decryptMessage;

// ── Signing & verification (RSA-PSS) ────────────────────────────────────────

/**
 * Sign a canonical envelope object with the user's signing private key.
 * Returns base64 signature.
 */
async function signEnvelope(envelopeObj) {
  const canonical = JSON.stringify(envelopeObj, Object.keys(envelopeObj).sort());
  const sigBuf = await crypto.subtle.sign(
    { name: "RSA-PSS", saltLength: 32 },
    CC.keys.sigPriv,
    strToBytes(canonical)
  );
  return buf2b64(sigBuf);
}

CC.signEnvelope = signEnvelope;

/**
 * Verify an RSA-PSS signature against a canonical envelope.
 * @param {object} envelopeObj
 * @param {string} signature_b64
 * @param {CryptoKey} senderSigPublicKey
 */
async function verifySignature(envelopeObj, signature_b64, senderSigPublicKey) {
  const canonical = JSON.stringify(envelopeObj, Object.keys(envelopeObj).sort());
  return crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 32 },
    senderSigPublicKey,
    b64toBuf(signature_b64),
    strToBytes(canonical)
  );
}

CC.verifySignature = verifySignature;

// ── CSR helpers (SPKI export for backend CSR submission) ─────────────────────

/**
 * Export the given public CryptoKey as a base64-encoded SPKI blob.
 */
async function exportPublicKeyB64(cryptoKey) {
  const spki = await crypto.subtle.exportKey("spki", cryptoKey);
  return buf2b64(spki);
}

CC.exportPublicKeyB64 = exportPublicKeyB64;

/**
 * Import an RSA-OAEP public key from base64-encoded SPKI.
 */
async function importRsaOaepPublicKey(spkiB64) {
  return crypto.subtle.importKey(
    "spki",
    b64toBuf(spkiB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );
}

CC.importRsaOaepPublicKey = importRsaOaepPublicKey;

/**
 * Import an RSA-PSS public key from base64-encoded SPKI.
 */
async function importRsaPssPublicKey(spkiB64) {
  return crypto.subtle.importKey(
    "spki",
    b64toBuf(spkiB64),
    { name: "RSA-PSS", hash: "SHA-256" },
    true,
    ["verify"]
  );
}

CC.importRsaPssPublicKey = importRsaPssPublicKey;

// ── Key-exists check for session startup ────────────────────────────────────

CC.keysLoaded = function () {
  return !!(CC.keys.encPriv && CC.keys.sigPriv);
};
