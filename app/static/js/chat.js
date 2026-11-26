/**
 * chat.js – Main chat application logic.
 *
 * Responsibilities:
 *   - Session guard (redirect to /login if no token)
 *   - Sidebar: render profile, conversation list, user search
 *   - Chat panel: load/poll messages, encrypt before send, decrypt on receive
 *   - Security: certificate validation, signature verification, status indicators
 *   - Key/certificate modal wiring
 *   - Socket.IO real-time delivery
 */

"use strict";

// ── Session guard ────────────────────────────────────────────────────────────

const TOKEN = sessionStorage.getItem("cc_token") || localStorage.getItem("cc_token");
const MY_UID = parseInt(sessionStorage.getItem("cc_user_id") || localStorage.getItem("cc_user_id")) || 0;
const MY_USERNAME = sessionStorage.getItem("cc_username") || localStorage.getItem("cc_username") || "User";
const IS_ADMIN = (sessionStorage.getItem("cc_is_admin") || localStorage.getItem("cc_is_admin")) === "1";

if (!TOKEN) {
  window.location.href = "/login";
}

const authH = { "Authorization": `Bearer ${TOKEN}`, "Content-Type": "application/json" };

// ── State ───────────────────────────────────────────────────────────────────

let currentConv = null;         // { conversation_id, other_user }
let peerCerts   = {};           // { userId: { enc: certObj, sig: certObj } }
let peerPubKeys = {};           // { userId: { enc: CryptoKey, sig: CryptoKey } }
let certValidationCache = {};   // { userId: { valid, reason } }
let pollInterval = null;
let lastMessageTs = null;

// ── Socket.IO ────────────────────────────────────────────────────────────────

let socket = null;
if (typeof io !== "undefined") {
  try {
    socket = io({ auth: { token: TOKEN } });

    socket.on("connect", () => {
      console.log("[Socket.IO] Connected");
      if (currentConv) joinRoom(currentConv.conversation_id);
    });

    socket.on("new_message", async (msg) => {
      if (!currentConv || msg.conversation_id !== currentConv.conversation_id) return;
      await renderMessage(msg);
      scrollToBottom();
    });
  } catch (err) {
    console.warn("[Socket.IO] initialization warning:", err);
  }
}

function joinRoom(convId) {
  if (socket) {
    socket.emit("join", { token: TOKEN, conversation_id: convId });
  }
}

// ── Global modal and button handlers (accessible directly via onclick) ───────

window.openKeyModal = function() {
  const el = document.getElementById("key-modal");
  if (el) el.classList.remove("hidden");
  updateKeyModalUI();
};

window.closeModal = function(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add("hidden");
};

window.logoutUser = function() {
  sessionStorage.clear();
  localStorage.removeItem("cc_token");
  localStorage.removeItem("cc_user_id");
  localStorage.removeItem("cc_username");
  localStorage.removeItem("cc_is_admin");
  window.location.href = "/login";
};

// ── Startup Initialization ───────────────────────────────────────────────────

function initApp() {
  // Profile
  const uEl = document.getElementById("my-username");
  if (uEl) uEl.textContent = MY_USERNAME;
  const aEl = document.getElementById("my-avatar");
  if (aEl) aEl.textContent = MY_USERNAME.charAt(0).toUpperCase() || "?";

  const adminBtn = document.getElementById("admin-btn");
  if (adminBtn && IS_ADMIN) adminBtn.style.display = "";

  // Load conversations
  loadConversations();

  // Modal close buttons
  document.querySelectorAll(".close-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const modalId = btn.dataset.modal;
      if (modalId) {
        const m = document.getElementById(modalId);
        if (m) m.classList.add("hidden");
      }
    });
  });

  // Logout
  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", () => window.logoutUser());
  }

  // Key button
  const keyBtn = document.getElementById("key-btn");
  if (keyBtn) {
    keyBtn.addEventListener("click", () => window.openKeyModal());
  }

  // Cert details button
  const certBtn = document.getElementById("cert-details-btn");
  if (certBtn) {
    certBtn.addEventListener("click", () => showCertDetails());
  }

  // User search
  const searchInput = document.getElementById("user-search");
  if (searchInput) {
    let searchTimer = null;
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      const q = searchInput.value.trim();
      if (!q) {
        document.getElementById("search-results").classList.add("hidden");
        return;
      }
      searchTimer = setTimeout(() => searchUsers(q), 300);
    });
  }

  // Message form
  const msgForm = document.getElementById("msg-form");
  if (msgForm) {
    msgForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("msg-input");
      const text = input.value.trim();
      if (!text || !currentConv) return;
      input.value = "";
      await sendMessage(text);
    });
  }

  // Key modal buttons
  const genKeysBtn = document.getElementById("gen-keys-btn");
  if (genKeysBtn) {
    genKeysBtn.addEventListener("click", async () => {
      const passphrase = prompt("Choose a passphrase to protect your private keys locally:");
      if (!passphrase) return;
      try {
        const fps = await CC.generateKeyPairs(passphrase);
        alert(`Keys generated!\n\nEncryption key fingerprint:\n${fps.encFingerprint}\n\nSigning key fingerprint:\n${fps.sigFingerprint}`);
        updateKeyModalUI();
      } catch (err) {
        alert("Key generation failed: " + err.message);
      }
    });
  }

  const reqEncBtn = document.getElementById("req-enc-cert-btn");
  if (reqEncBtn) {
    reqEncBtn.addEventListener("click", async () => {
      await requestCert("encryption");
    });
  }

  const reqSigBtn = document.getElementById("req-sig-cert-btn");
  if (reqSigBtn) {
    reqSigBtn.addEventListener("click", async () => {
      await requestCert("signing");
    });
  }

  const exportBtn = document.getElementById("export-keys-btn");
  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      if (!CC.keysLoaded()) { alert("Keys not loaded."); return; }
      const passphrase = document.getElementById("export-passphrase").value;
      if (!passphrase) { alert("Enter a passphrase to encrypt the export."); return; }
      try {
        await CC.exportAndSaveKeys(passphrase);
        const blob = JSON.parse(localStorage.getItem(`cc_keys_${MY_USERNAME}`));
        const dataStr = JSON.stringify(blob, null, 2);
        const a = document.createElement("a");
        a.href = "data:application/json," + encodeURIComponent(dataStr);
        a.download = `certichat_keys_${MY_USERNAME}.json`;
        a.click();
      } catch (err) {
        alert("Export failed: " + err.message);
      }
    });
  }

  const importBtn = document.getElementById("import-keys-btn");
  if (importBtn) {
    importBtn.addEventListener("click", async () => {
      const fileInput = document.getElementById("import-key-file");
      const passphrase = document.getElementById("import-passphrase").value;
      const statusEl = document.getElementById("import-status");
      statusEl.textContent = "";

      if (!fileInput.files.length || !passphrase) {
        statusEl.textContent = "Please select a file and enter the passphrase.";
        return;
      }
      try {
        const text = await fileInput.files[0].text();
        const blob = JSON.parse(text);
        localStorage.setItem(`cc_keys_${MY_USERNAME}`, JSON.stringify(blob));
        await CC.loadKeysFromStorage(passphrase);
        statusEl.textContent = "✓ Keys imported successfully.";
        updateKeyModalUI();
      } catch (err) {
        statusEl.textContent = "✗ Import failed: " + err.message;
      }
    });
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initApp);
} else {
  initApp();
}

window.unlockSavedKeys = async function() {
  const passphrase = prompt(`Enter key passphrase for ${MY_USERNAME}:`);
  if (!passphrase) return;
  try {
    await CC.loadKeysFromStorage(passphrase);
    alert("Keys unlocked successfully!");
    updateKeyModalUI();
  } catch (e) {
    alert("Unlock failed: " + e.message);
  }
};

function updateKeyModalUI() {
  const loaded = CC.keysLoaded();
  const statusEl = document.getElementById("key-status");

  if (loaded) {
    statusEl.textContent = "✓ Keys loaded in session";
    statusEl.style.color = "var(--success)";
    document.getElementById("req-enc-cert-btn").disabled = false;
    document.getElementById("req-sig-cert-btn").disabled = false;

    Promise.all([
      CC.publicKeyFingerprint(CC.keys.encPub),
      CC.publicKeyFingerprint(CC.keys.sigPub),
    ]).then(([ef, sf]) => {
      document.getElementById("key-fingerprints").innerHTML =
        `<div><b>Enc key SHA-256:</b><br/>${ef}</div>
         <div style="margin-top:6px"><b>Sig key SHA-256:</b><br/>${sf}</div>`;
    });
  } else if (CC.hasStoredKeys()) {
    statusEl.innerHTML = `Saved keys found in browser storage. <button class="btn btn-sm btn-outline" style="margin-left:8px" onclick="unlockSavedKeys()">Unlock Keys</button>`;
    statusEl.style.color = "var(--text-primary)";
    document.getElementById("key-fingerprints").textContent = "";
    document.getElementById("req-enc-cert-btn").disabled = true;
    document.getElementById("req-sig-cert-btn").disabled = true;
  } else {
    statusEl.textContent = "No keys in session. Generate or import keys.";
    statusEl.style.color = "var(--warning)";
    document.getElementById("key-fingerprints").textContent = "";
    document.getElementById("req-enc-cert-btn").disabled = true;
    document.getElementById("req-sig-cert-btn").disabled = true;
  }

  // Load my certs
  CCCerts.fetchUserCertificates(MY_UID).then(certs => {
    const container = document.getElementById("my-cert-list");
    if (!certs.length) {
      document.getElementById("cert-my-status").textContent = "No certificates issued yet.";
      container.innerHTML = "";
      return;
    }
    document.getElementById("cert-my-status").textContent = `${certs.length} certificate(s)`;
    container.innerHTML = certs.map(c => `
      <div style="border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:6px;font-size:12px">
        <b>${c.certificate_type}</b> – 
        <span class="badge badge-${c.status}">${c.status}</span><br/>
        Serial: <span class="mono">${c.serial_number.substring(0, 24)}…</span><br/>
        Expires: ${new Date(c.expires_at).toLocaleDateString()}
      </div>`).join("");
  });
}

async function requestCert(certType) {
  try {
    const result = await CCCerts.requestCertificate(certType);
    alert(`✓ ${certType.charAt(0).toUpperCase() + certType.slice(1)} certificate issued!\nSerial: ${result.serial_number}`);
    updateKeyModalUI();
  } catch (err) {
    alert("Certificate request failed: " + err.message);
  }
}

// ── Conversations ────────────────────────────────────────────────────────────

async function loadConversations() {
  const res = await fetch("/api/conversations", { headers: authH });
  if (!res.ok) return;
  const convs = await res.json();
  const list = document.getElementById("conv-list");
  list.innerHTML = "";

  convs.forEach(conv => {
    const other = conv.other_user;
    if (!other) return;
    const li = document.createElement("li");
    li.className = "conv-item";
    li.dataset.convId = conv.conversation_id;
    const time = conv.last_message_at
      ? formatTime(conv.last_message_at) : "";
    li.innerHTML = `
      <div class="avatar">${other.username[0].toUpperCase()}</div>
      <div class="conv-info">
        <div class="conv-name">${escHtml(other.username)}</div>
        <div class="conv-last">${time ? "Last: " + time : "No messages yet"}</div>
      </div>
      <div class="conv-meta">
        <span class="conv-time">${time}</span>
        ${conv.unread_count > 0 ? `<span class="badge-count">${conv.unread_count}</span>` : ""}
      </div>`;
    li.addEventListener("click", () => openConversation(conv, other));
    list.appendChild(li);
  });
}

async function openConversation(conv, other) {
  currentConv = conv;

  // Update sidebar active state
  document.querySelectorAll(".conv-item").forEach(el =>
    el.classList.toggle("active", el.dataset.convId == conv.conversation_id)
  );

  // Show chat panel
  document.getElementById("empty-state").classList.add("hidden");
  document.getElementById("chat-panel").classList.remove("hidden");

  // Set peer info
  document.getElementById("peer-username").textContent = other.username;
  document.getElementById("peer-avatar").textContent = other.username[0].toUpperCase();
  document.getElementById("messages").innerHTML = "";
  lastMessageTs = null;

  // Validate peer certificate
  updateCertStatus("cert-unknown", "Certificate: checking…");
  validatePeerCerts(other.user_id, other.username);

  // Join Socket.IO room
  joinRoom(conv.conversation_id);

  // Load messages
  await loadMessages(conv.conversation_id);
  scrollToBottom();

  // Start poll
  clearInterval(pollInterval);
  pollInterval = setInterval(() => pollMessages(), 3000);
}

function updateCertStatus(cls, text) {
  const el = document.getElementById("cert-status");
  el.className = `cert-status ${cls}`;
  el.textContent = text;
}

async function validatePeerCerts(userId, username) {
  if (certValidationCache[userId]) {
    const cv = certValidationCache[userId];
    updateCertStatus(cv.valid ? "cert-valid" : "cert-invalid",
      cv.valid ? "Certificate: ✓ Trusted" : `Certificate: ✗ ${cv.reason}`);
    return;
  }

  try {
    const certs = await CCCerts.fetchUserCertificates(userId);
    if (!certs.length) {
      updateCertStatus("cert-unknown", "Certificate: No cert found");
      return;
    }

    // Validate both certs
    const encCert = certs.find(c => c.certificate_type === "encryption");
    const sigCert = certs.find(c => c.certificate_type === "signing");

    peerCerts[userId] = { enc: encCert, sig: sigCert };

    // Validate at least the encryption cert
    const certToValidate = encCert || sigCert;
    if (!certToValidate) return;

    const vResult = await CCCerts.validateCertificateForUser(
      certToValidate.certificate_pem, username
    );

    certValidationCache[userId] = vResult;
    updateCertStatus(
      vResult.valid ? "cert-valid" : "cert-invalid",
      vResult.valid ? "Certificate: ✓ Trusted" : `Certificate: ✗ ${vResult.reason}`
    );

    if (vResult.valid) {
      // Pre-load public keys
      if (encCert) {
        peerPubKeys[userId] = peerPubKeys[userId] || {};
        peerPubKeys[userId].enc = await CCCerts.extractPublicKeyFromCertPem(
          encCert.certificate_pem, "encryption"
        );
      }
      if (sigCert) {
        peerPubKeys[userId] = peerPubKeys[userId] || {};
        peerPubKeys[userId].sig = await CCCerts.extractPublicKeyFromCertPem(
          sigCert.certificate_pem, "signing"
        );
      }
    }
  } catch (err) {
    updateCertStatus("cert-invalid", `Certificate: ✗ ${err.message}`);
  }
}

// ── Messages ─────────────────────────────────────────────────────────────────

async function loadMessages(convId) {
  const url = `/api/conversations/${convId}/messages` +
    (lastMessageTs ? `?since=${encodeURIComponent(lastMessageTs)}` : "");
  const res = await fetch(url, { headers: authH });
  if (!res.ok) return;
  const msgs = await res.json();
  for (const msg of msgs) {
    await renderMessage(msg);
  }
  if (msgs.length) lastMessageTs = msgs[msgs.length - 1].created_at;
}

async function pollMessages() {
  if (!currentConv) return;
  await loadMessages(currentConv.conversation_id);
  scrollToBottom();
}

async function sendMessage(plaintext) {
  if (!currentConv) return;

  const otherUserId = currentConv.other_user.user_id;

  if (!CC.keysLoaded()) {
    addSystemMessage("⚠ Your keys are not loaded. Open the key manager (🔐) to generate or import keys.");
    return;
  }

  // Check peer cert validity
  const cv = certValidationCache[otherUserId];
  if (!cv || !cv.valid) {
    addSystemMessage("⚠ Recipient certificate not trusted. Cannot send encrypted message.");
    return;
  }

  // Ensure peer public key loaded
  if (!peerPubKeys[otherUserId] || !peerPubKeys[otherUserId].enc) {
    addSystemMessage("⚠ Recipient encryption key not available.");
    return;
  }

  try {
    // 1. Encrypt the message
    const { ciphertext, nonce, encryptedAesKey } = await CC.encryptMessage(
      plaintext, peerPubKeys[otherUserId].enc
    );

    // 2. Build canonical envelope (without signature)
    const envelope = {
      sender_id:       MY_UID,
      recipient_id:    otherUserId,
      conversation_id: currentConv.conversation_id,
      timestamp:       new Date().toISOString(),
      ciphertext,
      nonce,
      encrypted_aes_key: encryptedAesKey,
    };

    // 3. Sign the envelope
    const signature = await CC.signEnvelope(envelope);

    // 4. Get our signing cert ID
    const myCerts = await CCCerts.fetchUserCertificates(MY_UID);
    const sigCert = myCerts.find(c => c.certificate_type === "signing" && c.status === "valid");

    // 5. Send to server
    const res = await fetch(`/api/conversations/${currentConv.conversation_id}/messages`, {
      method: "POST",
      headers: authH,
      body: JSON.stringify({
        recipient_id:        otherUserId,
        ciphertext,
        nonce,
        encrypted_aes_key:   encryptedAesKey,
        signature,
        sender_certificate_id: sigCert ? sigCert.certificate_id : null,
      }),
    });

    if (!res.ok) {
      const err = await res.json();
      addSystemMessage(`Send failed: ${err.error}`);
      return;
    }

    const msg = await res.json();
    await renderMessage(msg);
    scrollToBottom();
    lastMessageTs = msg.created_at;
  } catch (err) {
    addSystemMessage(`Encryption error: ${err.message}`);
  }
}

async function renderMessage(msg) {
  const msgId = `msg-${msg.message_id}`;
  if (document.getElementById(msgId)) return; // already rendered

  const isSent = msg.sender_id === MY_UID;
  const container = document.getElementById("messages");

  const wrapper = document.createElement("div");
  wrapper.className = `msg-bubble ${isSent ? "sent" : "received"}`;
  wrapper.id = msgId;

  let textHTML = `<div class="msg-text msg-error">🔒 (encrypted)</div>`;
  let sigIconHTML = `<span class="msg-sig-icon sig-unk" title="Signature: not checked">🔐</span>`;
  let sigOk = null;

  if (isSent) {
    // For sent messages try to decrypt with our own key (we encrypted to recipient)
    // We can't decrypt our own messages unless we also wrap to ourselves — skip display trick
    textHTML = `<div class="msg-text" style="color:var(--text-secondary);font-style:italic">[Encrypted – visible to recipient]</div>`;
    sigIconHTML = `<span class="msg-sig-icon sig-ok" title="Sent by you">✔</span>`;
  } else if (CC.hasStoredKeys()) {
    statusEl.innerHTML = `Saved keys found in browser storage. <button class="btn btn-sm btn-outline" style="margin-left:8px" onclick="unlockSavedKeys()">Unlock Keys</button>`;
    statusEl.style.color = "var(--text-primary)";
    document.getElementById("key-fingerprints").textContent = "";
    document.getElementById("req-enc-cert-btn").disabled = true;
    document.getElementById("req-sig-cert-btn").disabled = true;
  } else {
    // Try decrypt
    if (CC.keysLoaded() && msg.ciphertext && msg.nonce && msg.encrypted_aes_key) {
      try {
        const plaintext = await CC.decryptMessage(msg.ciphertext, msg.nonce, msg.encrypted_aes_key);
        textHTML = `<div class="msg-text">${escHtml(plaintext)}</div>`;
      } catch (err) {
        textHTML = `<div class="msg-text msg-error">🔒 Decryption failed: ${escHtml(err.message)}</div>`;
      }
    }

    // Try verify signature
    if (msg.signature && msg.sender_id) {
      const senderKeys = peerPubKeys[msg.sender_id];
      if (senderKeys && senderKeys.sig) {
        const envelope = {
          sender_id:       msg.sender_id,
          recipient_id:    msg.recipient_id,
          conversation_id: msg.conversation_id,
          timestamp:       msg.created_at,
          ciphertext:      msg.ciphertext,
          nonce:           msg.nonce,
          encrypted_aes_key: msg.encrypted_aes_key,
        };
        try {
          sigOk = await CC.verifySignature(envelope, msg.signature, senderKeys.sig);
        } catch (_) { sigOk = false; }
      }
      if (sigOk === true)
        sigIconHTML = `<span class="msg-sig-icon sig-ok" title="Signature verified ✓">✅</span>`;
      else if (sigOk === false)
        sigIconHTML = `<span class="msg-sig-icon sig-fail" title="Signature INVALID – message may be tampered!">⚠</span>`;
    }
  }

  wrapper.innerHTML = `
    ${textHTML}
    <div class="msg-meta">
      ${sigIconHTML}
      <span class="msg-time">${formatTime(msg.created_at)}</span>
    </div>`;

  container.appendChild(wrapper);
}

function addSystemMessage(text) {
  const container = document.getElementById("messages");
  const el = document.createElement("div");
  el.style.cssText = "text-align:center;font-size:12px;color:var(--text-secondary);padding:4px 0";
  el.textContent = text;
  container.appendChild(el);
  scrollToBottom();
}

function scrollToBottom() {
  const m = document.getElementById("messages");
  m.scrollTop = m.scrollHeight;
}

// ── User search ───────────────────────────────────────────────────────────────

async function searchUsers(q) {
  const res = await fetch(`/api/users?q=${encodeURIComponent(q)}`, { headers: authH });
  const users = res.ok ? await res.json() : [];
  const list = document.getElementById("search-results");
  list.innerHTML = "";

  if (!users.length) {
    list.classList.add("hidden"); return;
  }

  users
    .filter(u => u.user_id !== MY_UID)
    .forEach(u => {
      const li = document.createElement("li");
      li.innerHTML = `
        <div class="avatar">${u.username[0].toUpperCase()}</div>
        <span>${escHtml(u.username)}</span>`;
      li.addEventListener("click", async () => {
        list.classList.add("hidden");
        document.getElementById("user-search").value = "";
        await startConversation(u);
      });
      list.appendChild(li);
    });
  list.classList.remove("hidden");
}

async function startConversation(user) {
  const res = await fetch("/api/conversations", {
    method: "POST",
    headers: authH,
    body: JSON.stringify({ other_user_id: user.user_id }),
  });
  const conv = await res.json();
  conv.other_user = user;
  await loadConversations();
  await openConversation(conv, user);
}

// ── Certificate details modal ─────────────────────────────────────────────────

async function showCertDetails() {
  if (!currentConv) return;
  const uid = currentConv.other_user.user_id;
  const modal = document.getElementById("cert-modal");
  const body  = document.getElementById("cert-modal-body");
  modal.classList.remove("hidden");
  body.innerHTML = "<p>Loading…</p>";

  try {
    const certs = await CCCerts.fetchUserCertificates(uid);
    if (!certs.length) { body.innerHTML = "<p>No certificates found for this user.</p>"; return; }

    body.innerHTML = certs.map(c => `
      <div style="margin-bottom:16px">
        <div class="cert-field">
          <div class="label">Type</div>
          <div class="value">${c.certificate_type}</div>
        </div>
        <div class="cert-field">
          <div class="label">Status</div>
          <div class="value"><span class="badge badge-${c.status}">${c.status}</span></div>
        </div>
        <div class="cert-field">
          <div class="label">Serial Number</div>
          <div class="value">${c.serial_number}</div>
        </div>
        <div class="cert-field">
          <div class="label">Issued</div>
          <div class="value">${new Date(c.issued_at).toLocaleString()}</div>
        </div>
        <div class="cert-field">
          <div class="label">Expires</div>
          <div class="value">${new Date(c.expires_at).toLocaleString()}</div>
        </div>
        ${CCCerts.renderCertDetails(c.certificate_pem)}
        <hr/>
      </div>`).join("");
  } catch (err) {
    body.innerHTML = `<p class="error">Error: ${err.message}</p>`;
  }
}
window.showCertDetails = showCertDetails;

// ── Utilities ─────────────────────────────────────────────────────────────────

function escHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTime(isoStr) {
  if (!isoStr) return "";
  const d = new Date(isoStr);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  return d.toLocaleDateString();
}
