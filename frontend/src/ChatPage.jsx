import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, clearSession, formatTime, getToken } from "./api.js";

const CC = window.CC;
const CCCerts = window.CCCerts;

function Avatar({ username, id }) {
  return <div className="avatar" key={id}>{username?.charAt(0).toUpperCase() || "?"}</div>;
}

function Modal({ title, onClose, children, wide = false }) {
  return (
    <div className="modal" role="presentation" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <section className={`modal-content${wide ? " modal-wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
        <header className="modal-header">
          <h3>{title}</h3>
          <button className="close-btn" type="button" onClick={onClose} aria-label="Close">✕</button>
        </header>
        {children}
      </section>
    </div>
  );
}

export default function ChatPage({ onNavigate, onLogout }) {
  const MY_UID = Number(sessionStorage.getItem("cc_user_id"));
  const MY_USERNAME = sessionStorage.getItem("cc_username") || "User";
  const IS_ADMIN = sessionStorage.getItem("cc_is_admin") === "1";
  const [conversations, setConversations] = useState([]);
  const [selected, setSelected] = useState(null);
  const [messages, setMessages] = useState([]);
  const [draft, setDraft] = useState("");
  const [search, setSearch] = useState("");
  const [searchResults, setSearchResults] = useState([]);
  const [trust, setTrust] = useState({ valid: false, checking: false, reason: "Not checked" });
  const [pageError, setPageError] = useState("");
  const [busy, setBusy] = useState(false);
  const [modal, setModal] = useState("");
  const [myCertificates, setMyCertificates] = useState([]);
  const [peerCertificates, setPeerCertificates] = useState([]);
  const [keyLoaded, setKeyLoaded] = useState(Boolean(CC?.keysLoaded()));
  const [keyStatus, setKeyStatus] = useState("");
  const [fingerprints, setFingerprints] = useState([]);
  const [importStatus, setImportStatus] = useState("");
  const [importing, setImporting] = useState(false);
  const [certLoading, setCertLoading] = useState(false);
  const messagesEndRef = useRef(null);
  const selectedRef = useRef(null);
  const socketRef = useRef(null);
  const processedIdsRef = useRef(new Set());
  const lastCreatedRef = useRef({});
  const trustCacheRef = useRef(new Map());

  const refreshConversations = useCallback(async () => {
    const data = await apiRequest("/api/conversations");
    setConversations(data);
  }, []);

  const refreshMyCertificates = useCallback(async () => {
    const certs = await CCCerts.fetchUserCertificates(MY_UID);
    setMyCertificates(certs);
    return certs;
  }, []);

  const validatePeer = useCallback(async (user, force = false) => {
    const cached = trustCacheRef.current.get(user.user_id);
    if (!force && cached && Date.now() - cached.checkedAt < 5000) return cached;

    setTrust({ valid: false, checking: true, reason: "Checking certificates…" });
    try {
      const certs = await CCCerts.fetchUserCertificates(user.user_id);
      const encryption = certs.find((cert) => cert.certificate_type === "encryption");
      const signing = certs.find((cert) => cert.certificate_type === "signing");
      if (!encryption || !signing) {
        throw new Error("Both encryption and signing certificates are required");
      }
      const results = await Promise.all([
        CCCerts.validateCertificateForUser(encryption.certificate_pem, user.username, "encryption"),
        CCCerts.validateCertificateForUser(signing.certificate_pem, user.username, "signing"),
      ]);
      const invalid = results.find((result) => !result.valid);
      if (invalid) throw new Error(invalid.reason || "Certificate validation failed");
      const keys = {
        encryption: await CCCerts.extractPublicKeyFromCertPem(encryption.certificate_pem, "encryption"),
        signing: await CCCerts.extractPublicKeyFromCertPem(signing.certificate_pem, "signing"),
      };
      const result = {
        valid: true,
        reason: "Trusted",
        checkedAt: Date.now(),
        certificates: { encryption, signing },
        keys,
      };
      trustCacheRef.current.set(user.user_id, result);
      if (selectedRef.current?.other_user?.user_id === user.user_id) {
        setTrust({ valid: true, checking: false, reason: "✓ Trusted" });
      }
      return result;
    } catch (error) {
      const result = { valid: false, reason: error.message, checkedAt: Date.now() };
      trustCacheRef.current.set(user.user_id, result);
      if (selectedRef.current?.other_user?.user_id === user.user_id) {
        setTrust({ valid: false, checking: false, reason: error.message });
      }
      return result;
    }
  }, []);

  const renderMessage = useCallback(async (message, conversation) => {
    const isSent = message.sender_id === MY_UID;
    if (isSent) {
      if (message.localPlaintext) {
        return { ...message, isSent, text: message.localPlaintext, verification: "verified", isPlaceholder: false };
      }
      if (message.sender_encrypted_aes_key) {
        if (!keyLoaded || !CC.keysLoaded()) {
          return {
            ...message,
            isSent,
            text: "🔒 Unlock your keys to decrypt this message.",
            verification: "sent",
            isPlaceholder: true,
          };
        }
        try {
          const plaintext = await CC.decryptMessage(
            message.ciphertext,
            message.nonce,
            message.sender_encrypted_aes_key,
          );
          return { ...message, isSent, text: plaintext, verification: "verified", isPlaceholder: false };
        } catch (error) {
          return {
            ...message,
            isSent,
            text: `🔒 Decryption failed: ${error.message}`,
            verification: "sent",
            isPlaceholder: true,
          };
        }
      }
      return { ...message, isSent, text: "[Sent; encrypted for recipient]", verification: "sent", isPlaceholder: true };
    }

    const peer = conversation?.other_user;
    const senderName = message.sender_username || peer?.username;
    if (!peer || message.sender_id !== peer.user_id || senderName !== peer.username) {
      return {
        ...message,
        isSent,
        text: "🔒 Message rejected: sender identity does not match.",
        verification: "failed",
      };
    }

    const peerTrust = await validatePeer(peer);
    if (!peerTrust.valid) {
      return {
        ...message,
        isSent,
        text: `🔒 Message rejected: ${peerTrust.reason}`,
        verification: "failed",
      };
    }
    if (
      peerTrust.certificates.signing.certificate_id !== message.sender_certificate_id
    ) {
      return {
        ...message,
        isSent,
        text: "🔒 Message rejected: signing certificate does not match.",
        verification: "failed",
      };
    }

    const envelope = {
      sender_id: message.sender_id,
      recipient_id: message.recipient_id,
      conversation_id: message.conversation_id,
      timestamp: message.timestamp,
      ciphertext: message.ciphertext,
      nonce: message.nonce,
      encrypted_aes_key: message.encrypted_aes_key,
      sender_certificate_id: message.sender_certificate_id,
    };
    let validSignature = false;
    try {
      validSignature = await CC.verifySignature(
        envelope,
        message.signature,
        peerTrust.keys.signing,
      );
    } catch {
      validSignature = false;
    }
    if (!validSignature) {
      return {
        ...message,
        isSent,
        text: "🔒 Message rejected: signature verification failed.",
        verification: "failed",
      };
    }
    if (!keyLoaded || !CC.keysLoaded()) {
      return {
        ...message,
        isSent,
        text: "🔒 Signature verified. Unlock your keys to decrypt this message.",
        verification: "verified",
      };
    }
    try {
      const plaintext = await CC.decryptMessage(
        message.ciphertext,
        message.nonce,
        message.encrypted_aes_key,
      );
      return { ...message, isSent, text: plaintext, verification: "verified" };
    } catch (error) {
      return {
        ...message,
        isSent,
        text: `🔒 Decryption failed: ${error.message}`,
        verification: "verified",
      };
    }
  }, [validatePeer, keyLoaded]);

  const appendMessage = useCallback(async (message, conversation = selectedRef.current) => {
    if (processedIdsRef.current.has(message.message_id)) return;
    processedIdsRef.current.add(message.message_id);
    const rendered = await renderMessage(message, conversation);
    setMessages((current) => [...current, rendered]);
  }, [renderMessage]);

  const fetchMessages = useCallback(async (conversation) => {
    if (!conversation) return;
    const conversationId = conversation.conversation_id;
    const last = lastCreatedRef.current[conversationId];
    const query = last ? `?since=${encodeURIComponent(last)}` : "";
    const data = await apiRequest(`/api/conversations/${conversationId}/messages${query}`);
    for (const message of data) {
      await appendMessage(message, conversation);
    }
    if (data.length) {
      lastCreatedRef.current[conversationId] = data[data.length - 1].created_at;
    }
  }, [appendMessage]);

  useEffect(() => {
    let active = true;
    apiRequest("/api/auth/me")
      .then(async (user) => {
        if (!active) return;
        if (String(user.user_id) !== String(MY_UID)) {
          throw new Error("Your saved session is invalid. Please log in again.");
        }
        await refreshConversations();
      })
      .catch((error) => {
        setPageError(error.message);
        if (error.status === 401 || error.status === 422) {
          clearSession();
          onNavigate("/login");
        }
      });

    const io = window.io;
    if (io) {
      const socket = io({ auth: { token: getToken() } });
      socketRef.current = socket;
      socket.on("new_message", (message) => {
        const current = selectedRef.current;
        if (current?.conversation_id === message.conversation_id) {
          appendMessage(message, current).catch((error) => setPageError(error.message));
        }
        refreshConversations().catch((error) => setPageError(error.message));
      });
      socket.on("connect_error", (error) => setPageError(`Live connection error: ${error.message}`));
    }
    return () => {
      active = false;
      socketRef.current?.disconnect();
      socketRef.current = null;
    };
  }, [appendMessage, onNavigate, refreshConversations]);

  useEffect(() => {
    selectedRef.current = selected;
    if (!selected) return undefined;
    let active = true;
    setMessages([]);
    setTrust({ valid: false, checking: true, reason: "Checking certificates…" });
    processedIdsRef.current = new Set();
    lastCreatedRef.current[selected.conversation_id] = null;

    validatePeer(selected.other_user, true)
      .then(() => fetchMessages(selected))
      .catch((error) => setPageError(error.message));

    if (socketRef.current) {
      socketRef.current.emit("join", {
        token: getToken(),
        conversation_id: selected.conversation_id,
      });
    }
    const timer = window.setInterval(() => {
      if (active) fetchMessages(selected).catch((error) => setPageError(error.message));
    }, 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
      socketRef.current?.emit("leave", { conversation_id: selected.conversation_id });
    };
  }, [selected?.conversation_id, fetchMessages, validatePeer]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages]);

  useEffect(() => {
    const query = search.trim();
    if (!query) {
      setSearchResults([]);
      return undefined;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      apiRequest(`/api/users?q=${encodeURIComponent(query)}`)
        .then((users) => {
          if (active) setSearchResults(users.filter((user) => user.user_id !== MY_UID));
        })
        .catch((error) => {
          if (active) setPageError(error.message);
        });
    }, 300);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [search]);

  const openConversation = async (conversation) => {
    setPageError("");
    setSearch("");
    setSearchResults([]);
    setSelected(conversation);
    setConversations((current) => current.map((item) => item.conversation_id === conversation.conversation_id
      ? { ...item, unread_count: 0 }
      : item));
  };

  const startConversation = async (user) => {
    try {
      const conversation = await apiRequest("/api/conversations", {
        method: "POST",
        body: JSON.stringify({ other_user_id: user.user_id }),
      });
      conversation.other_user = user;
      await refreshConversations();
      await openConversation(conversation);
    } catch (error) {
      setPageError(error.message);
    }
  };

  const sendMessage = async (event) => {
    event.preventDefault();
    const text = draft.trim();
    const conversation = selectedRef.current;
    if (!text || !conversation || busy) return;
    if (!CC.keysLoaded()) {
      setPageError("Unlock your keys before sending a message.");
      return;
    }
    setBusy(true);
    setDraft("");
    try {
      const target = await validatePeer(conversation.other_user);
      if (!target.valid) throw new Error(`Recipient certificate is not trusted: ${target.reason}`);
      const senderCerts = await refreshMyCertificates();
      const signingCert = senderCerts.find((cert) => cert.certificate_type === "signing");
      if (!signingCert) throw new Error("You need a valid signing certificate before sending.");
      const encrypted = await CC.encryptMessage(text, target.keys.encryption);
      const timestamp = new Date().toISOString();
      const envelope = {
        sender_id: MY_UID,
        recipient_id: conversation.other_user.user_id,
        conversation_id: conversation.conversation_id,
        timestamp,
        ciphertext: encrypted.ciphertext,
        nonce: encrypted.nonce,
        encrypted_aes_key: encrypted.encryptedAesKey,
        sender_certificate_id: signingCert.certificate_id,
      };
      const signature = await CC.signEnvelope(envelope);
      const message = await apiRequest(
        `/api/conversations/${conversation.conversation_id}/messages`,
        {
          method: "POST",
          body: JSON.stringify({
            recipient_id: envelope.recipient_id,
            ciphertext: envelope.ciphertext,
            nonce: envelope.nonce,
            encrypted_aes_key: envelope.encrypted_aes_key,
            sender_encrypted_aes_key: encrypted.senderEncryptedAesKey,
            signature,
            sender_certificate_id: envelope.sender_certificate_id,
            timestamp,
          }),
        },
      );
      await appendMessage({ ...message, localPlaintext: text }, conversation);
      await refreshConversations();
    } catch (error) {
      setPageError(`Message could not be sent: ${error.message}`);
    } finally {
      setBusy(false);
    }
  };

  const openKeys = async () => {
    setModal("keys");
    setKeyLoaded(Boolean(CC.keysLoaded()));
    setKeyStatus("");
    try {
      await refreshMyCertificates();
    } catch (error) {
      setKeyStatus(`Could not load certificates: ${error.message}`);
    }
    if (CC.keysLoaded()) {
      setFingerprints(await Promise.all([
        CC.publicKeyFingerprint(CC.keys.encPub),
        CC.publicKeyFingerprint(CC.keys.sigPub),
      ]));
    }
  };

  const generateKeys = async () => {
    const passphrase = window.prompt("Choose a passphrase to protect your private keys locally:");
    if (!passphrase) return;
    setBusy(true);
    try {
      const result = await CC.generateKeyPairs(passphrase);
      setFingerprints([result.encFingerprint, result.sigFingerprint]);
      setKeyLoaded(true);
      setKeyStatus("Keys generated and saved to this browser.");
    } catch (error) {
      setKeyStatus(`Key generation failed: ${error.message}`);
    } finally {
      setBusy(false);
    }
  };

  const unlockKeys = async () => {
    const passphrase = window.prompt(`Enter key passphrase for ${MY_USERNAME}:`);
    if (!passphrase) return;
    try {
      await CC.loadKeysFromStorage(passphrase);
      setKeyLoaded(true);
      setFingerprints(await Promise.all([
        CC.publicKeyFingerprint(CC.keys.encPub),
        CC.publicKeyFingerprint(CC.keys.sigPub),
      ]));
      setKeyStatus("Keys unlocked.");
    } catch (error) {
      setKeyStatus(`Unlock failed: ${error.message}`);
    }
  };

  const requestCertificate = async (type) => {
    try {
      const result = await CCCerts.requestCertificate(type);
      setKeyStatus(`${type} certificate issued: ${result.serial_number}`);
      trustCacheRef.current.clear();
      await refreshMyCertificates();
    } catch (error) {
      setKeyStatus(`Certificate request failed: ${error.message}`);
    }
  };

  const exportKeys = async () => {
    const passphrase = document.getElementById("export-passphrase")?.value;
    if (!CC.keysLoaded()) {
      setKeyStatus("Unlock your keys before exporting.");
      return;
    }
    if (!passphrase) {
      setKeyStatus("Enter a passphrase for the encrypted key export.");
      return;
    }
    try {
      await CC.exportAndSaveKeys(passphrase);
      const blob = localStorage.getItem(`cc_keys_${MY_USERNAME}`);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([blob], { type: "application/json" }));
      link.download = `certichat_keys_${MY_USERNAME}.json`;
      link.click();
      URL.revokeObjectURL(link.href);
      setKeyStatus("Encrypted keys exported.");
    } catch (error) {
      setKeyStatus(`Export failed: ${error.message}`);
    }
  };

  const importKeys = async () => {
    const file = document.getElementById("import-key-file")?.files?.[0];
    const passphrase = document.getElementById("import-passphrase")?.value;
    if (!file || !passphrase) {
      setImportStatus("Choose an encrypted key file and enter its passphrase.");
      return;
    }
    setImporting(true);
    try {
      const blob = JSON.parse(await file.text());
      if (blob.username !== MY_USERNAME || blob.version !== 1) {
        throw new Error("This key file does not belong to this account or is unsupported.");
      }
      localStorage.setItem(`cc_keys_${MY_USERNAME}`, JSON.stringify(blob));
      await CC.loadKeysFromStorage(passphrase);
      setKeyLoaded(true);
      setFingerprints(await Promise.all([
        CC.publicKeyFingerprint(CC.keys.encPub),
        CC.publicKeyFingerprint(CC.keys.sigPub),
      ]));
      setImportStatus("Keys imported successfully.");
    } catch (error) {
      setImportStatus(`Import failed: ${error.message}`);
    } finally {
      setImporting(false);
    }
  };

  const openCertificateDetails = async () => {
    if (!selected) return;
    setModal("certificates");
    setCertLoading(true);
    setPeerCertificates([]);
    try {
      setPeerCertificates(await CCCerts.fetchUserCertificates(selected.other_user.user_id));
    } catch (error) {
      setPageError(`Could not load certificate details: ${error.message}`);
    } finally {
      setCertLoading(false);
    }
  };

  const hasSavedKeys = CC.hasStoredKeys();

  return (
    <div id="app">
      <aside id="sidebar" className={selected ? "sidebar-selected" : ""}>
        <header className="sidebar-header">
          <div className="profile-info">
            <Avatar username={MY_USERNAME} />
            <span>{MY_USERNAME}</span>
          </div>
          <div className="sidebar-actions">
            <button className="icon-btn" type="button" title="Manage Keys & Certificates" onClick={openKeys}>🔐</button>
            {IS_ADMIN && (
              <button className="icon-btn" type="button" title="Admin Dashboard" onClick={() => onNavigate("/admin/")}>⚙️</button>
            )}
            <button className="icon-btn" type="button" title="Logout" onClick={onLogout}>⬛</button>
          </div>
        </header>
        <div className="search-box">
          <input
            type="text"
            placeholder="Search users to chat…"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            aria-label="Search users"
          />
        </div>
        {search.trim() ? (
          <ul className="user-list">
            {searchResults.map((user) => (
              <li key={user.user_id} onClick={() => startConversation(user)} onKeyDown={(event) => {
                if (event.key === "Enter") startConversation(user);
              }} role="button" tabIndex={0}>
                <Avatar username={user.username} id={user.user_id} />
                <span>{user.username}</span>
              </li>
            ))}
            {!searchResults.length && <li className="list-message">No users found.</li>}
          </ul>
        ) : (
          <ul className="conv-list">
            {conversations.map((conversation) => {
              const peer = conversation.other_user;
              if (!peer) return null;
              const last = conversation.last_message_at;
              return (
                <li
                  className={`conv-item${selected?.conversation_id === conversation.conversation_id ? " active" : ""}`}
                  key={conversation.conversation_id}
                  onClick={() => openConversation(conversation)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") openConversation(conversation);
                  }}
                  role="button"
                  tabIndex={0}
                >
                  <Avatar username={peer.username} id={peer.user_id} />
                  <div className="conv-info">
                    <div className="conv-name">{peer.username}</div>
                    <div className="conv-last">{last ? `Last: ${formatTime(last)}` : "No messages yet"}</div>
                  </div>
                  <div className="conv-meta">
                    <span className="conv-time">{last ? formatTime(last) : ""}</span>
                    {conversation.unread_count > 0 && <span className="badge-count">{conversation.unread_count}</span>}
                  </div>
                </li>
              );
            })}
            {!conversations.length && <li className="list-message">Start by searching for a user.</li>}
          </ul>
        )}
      </aside>

      <main id="chat-area">
        {!selected ? (
          <div className="empty-state">
            <div className="empty-icon">💬</div>
            <h2>CertiChat</h2>
            <p>Select a conversation or search for a user to start chatting securely.</p>
          </div>
        ) : (
          <section id="chat-panel">
            <header className="chat-header">
              <button className="icon-btn mobile-back" type="button" onClick={() => setSelected(null)} aria-label="Back to conversations">←</button>
              <Avatar username={selected.other_user.username} id={selected.other_user.user_id} />
              <div className="peer-info">
                <strong>{selected.other_user.username}</strong>
                <div className={`cert-status ${trust.checking ? "cert-unknown" : trust.valid ? "cert-valid" : "cert-invalid"}`}>
                  Certificate: {trust.checking ? "checking…" : trust.valid ? "✓ Trusted" : `✗ ${trust.reason}`}
                </div>
              </div>
              <button className="icon-btn" type="button" title="Certificate details" onClick={openCertificateDetails}>🔏</button>
            </header>
            {pageError && <div className="chat-alert" role="alert">{pageError}<button onClick={() => setPageError("")}>×</button></div>}
            <div className="messages">
              {messages.map((message) => (
                <div
                  className={`msg-bubble ${message.isSent ? "sent" : "received"}`}
                  key={`${message.conversation_id}-${message.message_id}`}
                >
                  <div className={`msg-text${message.verification === "failed" ? " msg-error" : ""}${message.isPlaceholder ? " msg-sent-placeholder" : ""}`}>
                    {message.text}
                  </div>
                  <div className="msg-meta">
                    <span
                      className={`msg-sig-icon ${message.verification === "verified" ? "sig-ok" : message.verification === "failed" ? "sig-fail" : "sig-unk"}`}
                      title={message.verification === "verified" ? "Signature verified" : message.verification === "failed" ? "Verification failed" : "Encrypted message"}
                    >
                      {message.verification === "verified" ? "✅" : message.verification === "failed" ? "⚠" : message.isSent ? "↗" : "🔐"}
                    </span>
                    <span className="msg-time">{formatTime(message.created_at)}</span>
                  </div>
                </div>
              ))}
              <div ref={messagesEndRef} />
            </div>
            <form className="composer" onSubmit={sendMessage}>
              <input
                type="text"
                placeholder="Type an encrypted message…"
                autoComplete="off"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                aria-label="Message"
              />
              <button className="btn btn-send" type="submit" disabled={busy || !trust.valid || !draft.trim()} aria-label="Send message">➤</button>
            </form>
          </section>
        )}
      </main>

      {modal === "keys" && (
        <Modal title="🔐 Keys & Certificates" onClose={() => setModal("")}>
          <div className="modal-body">
            <section className="key-section">
              <h4>Your Key Pairs</h4>
              <p className="key-status">
                {keyLoaded ? "✓ Keys loaded in this session" : hasSavedKeys ? "Saved encrypted keys found in this browser." : "No keys generated yet."}
              </p>
              {fingerprints.map((fingerprint, index) => (
                <div className="key-fingerprints" key={fingerprint}>
                  <b>{index === 0 ? "Encryption" : "Signing"} key SHA-256:</b><br />{fingerprint}
                </div>
              ))}
              {!keyLoaded && hasSavedKeys && <button className="btn btn-outline" onClick={unlockKeys}>Unlock Keys</button>}
              <button className="btn btn-primary" onClick={generateKeys} disabled={busy}>Generate Key Pairs</button>
            </section>
            <hr />
            <section className="key-section">
              <h4>Your Certificates</h4>
              <p>{myCertificates.length ? `${myCertificates.length} certificate(s)` : "No certificates issued yet."}</p>
              {myCertificates.map((certificate) => (
                <div className="owned-cert" key={certificate.certificate_id}>
                  <b>{certificate.certificate_type}</b> <span className={`badge badge-${certificate.status}`}>{certificate.status}</span>
                  <br />Serial: <span className="mono">{certificate.serial_number.slice(0, 24)}…</span>
                  <br />Expires: {formatTime(certificate.expires_at, true)}
                </div>
              ))}
              <button className="btn btn-secondary" disabled={!keyLoaded || busy} onClick={() => requestCertificate("encryption")}>Request Encryption Certificate</button>
              <button className="btn btn-secondary" disabled={!keyLoaded || busy} onClick={() => requestCertificate("signing")}>Request Signing Certificate</button>
            </section>
            <hr />
            <section className="key-section">
              <h4>Export / Import Keys</h4>
              <p className="note">Private keys are protected with a passphrase using AES-GCM. They never leave your browser unencrypted.</p>
              <label>Passphrase for export<input type="password" id="export-passphrase" autoComplete="new-password" /></label>
              <button className="btn btn-outline" onClick={exportKeys}>Export Encrypted Keys</button>
              <label>Import encrypted key file<input type="file" id="import-key-file" accept=".json,application/json" /></label>
              <label>Passphrase for import<input type="password" id="import-passphrase" autoComplete="current-password" /></label>
              <button className="btn btn-outline" onClick={importKeys} disabled={importing}>{importing ? "Importing…" : "Import Keys"}</button>
              {importStatus && <p className="import-status" role="status">{importStatus}</p>}
              {keyStatus && <p className="import-status" role="status">{keyStatus}</p>}
            </section>
          </div>
        </Modal>
      )}

      {modal === "certificates" && (
        <Modal title="🔏 Certificate Details" onClose={() => setModal("")} wide>
          <div className="modal-body">
            {certLoading && <p>Loading certificates…</p>}
            {!certLoading && !peerCertificates.length && <p>No certificates found for this user.</p>}
            {peerCertificates.map((certificate) => (
              <section key={certificate.certificate_id}>
                <div className="cert-field"><div className="label">Type</div><div className="value">{certificate.certificate_type}</div></div>
                <div className="cert-field"><div className="label">Status</div><div className="value"><span className={`badge badge-${certificate.status}`}>{certificate.status}</span></div></div>
                <div className="cert-field"><div className="label">Serial Number</div><div className="value">{certificate.serial_number}</div></div>
                <div className="cert-field"><div className="label">Issued</div><div className="value">{formatTime(certificate.issued_at, true)}</div></div>
                <div className="cert-field"><div className="label">Expires</div><div className="value">{formatTime(certificate.expires_at, true)}</div></div>
                <pre className="cert-pem">{certificate.certificate_pem}</pre>
                <hr />
              </section>
            ))}
          </div>
        </Modal>
      )}
      {pageError && !selected && <div className="global-alert" role="alert">{pageError}</div>}
    </div>
  );
}
