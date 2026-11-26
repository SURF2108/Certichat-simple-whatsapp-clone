import { useEffect, useState } from "react";
import { apiRequest, formatTime } from "./api.js";

const TABS = [
  { id: "users", label: "Users" },
  { id: "certs", label: "Certificates" },
  { id: "audit", label: "Audit Log" },
];

export default function AdminPage({ onNavigate, onLogout }) {
  const [activeTab, setActiveTab] = useState("users");
  const [loaded, setLoaded] = useState({});
  const [users, setUsers] = useState([]);
  const [certificates, setCertificates] = useState([]);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const loadTab = async (tab, force = false) => {
    if (loaded[tab] && !force) return;
    setLoading(true);
    setError("");
    try {
      if (tab === "users") setUsers(await apiRequest("/admin/api/users"));
      if (tab === "certs") setCertificates(await apiRequest("/admin/api/certificates"));
      if (tab === "audit") setEvents(await apiRequest("/admin/api/audit?limit=100"));
      setLoaded((current) => ({ ...current, [tab]: true }));
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTab("users");
  }, []);

  const disableUser = async (user) => {
    if (!window.confirm(`Disable ${user.username}'s account?`)) return;
    try {
      await apiRequest(`/admin/api/users/${user.user_id}/disable`, { method: "POST" });
      setLoaded((current) => ({ ...current, users: false }));
      await loadTab("users", true);
    } catch (requestError) {
      setError(requestError.message);
    }
  };

  const revokeCertificate = async (certificate) => {
    const reason = window.prompt("Revocation reason:", "admin_revoked");
    if (!reason) return;
    try {
      await apiRequest(`/api/pki/certificates/${certificate.certificate_id}/revoke`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      });
      setLoaded((current) => ({ ...current, certs: false }));
      await loadTab("certs", true);
    } catch (requestError) {
      setError(requestError.message);
    }
  };

  return (
    <>
      <header className="admin-header">
        <div className="auth-logo">
          <svg viewBox="0 0 48 48" width="32" height="32" fill="none" aria-hidden="true">
            <circle cx="24" cy="24" r="24" fill="#25D366" />
            <path d="M24 10a14 14 0 0 1 11.3 22.2l1.9 5.6-5.8-1.8A14 14 0 1 1 24 10z" fill="#fff" />
          </svg>
          <span>CertiChat Admin</span>
        </div>
        <div className="admin-header-actions">
          <button className="btn btn-outline btn-sm" onClick={() => onNavigate("/chat")}>← Back to Chat</button>
          <button className="btn btn-sm" onClick={onLogout}>Logout</button>
        </div>
      </header>
      <main className="admin-container">
        <nav className="admin-nav" aria-label="Admin sections">
          {TABS.map((tab) => (
            <button
              className={`admin-nav-btn${activeTab === tab.id ? " active" : ""}`}
              key={tab.id}
              onClick={() => {
                setActiveTab(tab.id);
                loadTab(tab.id);
              }}
            >
              {tab.label}
            </button>
          ))}
        </nav>
        <section className="admin-tab">
          <div className="admin-title-row">
            <h2>{activeTab === "users" ? "Registered Users" : activeTab === "certs" ? "Issued Certificates" : "Audit Log"}</h2>
            {activeTab === "audit" && <small>(last 100 events)</small>}
          </div>
          {error && <div className="alert alert-error" role="alert">{error}</div>}
          {loading && <p>Loading…</p>}
          {!loading && !error && activeTab === "users" && (
            users.length ? (
              <div className="table-scroll">
                <table className="admin-table">
                  <thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead>
                  <tbody>{users.map((user) => (
                    <tr key={user.user_id}>
                      <td>{user.user_id}</td><td>{user.username}</td><td>{user.email}</td>
                      <td><span className={`badge badge-${user.account_status}`}>{user.account_status}</span></td>
                      <td>{formatTime(user.created_at, true)}</td>
                      <td>{user.account_status === "active" && (
                        <button className="btn btn-sm btn-danger" onClick={() => disableUser(user)}>Disable</button>
                      )}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            ) : <p>No users found.</p>
          )}
          {!loading && !error && activeTab === "certs" && (
            certificates.length ? (
              <div className="table-scroll">
                <table className="admin-table">
                  <thead><tr><th>ID</th><th>User</th><th>Type</th><th>Serial</th><th>Status</th><th>Expires</th><th>Actions</th></tr></thead>
                  <tbody>{certificates.map((certificate) => (
                    <tr key={certificate.certificate_id}>
                      <td>{certificate.certificate_id}</td><td>{certificate.user_id}</td>
                      <td>{certificate.certificate_type}</td>
                      <td className="mono">{certificate.serial_number.slice(0, 16)}…</td>
                      <td><span className={`badge badge-${certificate.status}`}>{certificate.status}</span></td>
                      <td>{formatTime(certificate.expires_at, true)}</td>
                      <td>{certificate.status === "valid" && (
                        <button className="btn btn-sm btn-danger" onClick={() => revokeCertificate(certificate)}>Revoke</button>
                      )}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            ) : <p>No certificates found.</p>
          )}
          {!loading && !error && activeTab === "audit" && (
            events.length ? (
              <div className="table-scroll">
                <table className="admin-table">
                  <thead><tr><th>ID</th><th>Actor</th><th>Event</th><th>Time</th><th>Details</th></tr></thead>
                  <tbody>{events.map((event) => (
                    <tr key={event.event_id}>
                      <td>{event.event_id}</td><td>{event.actor_user_id ?? "—"}</td>
                      <td>{event.event_type}</td><td>{formatTime(event.event_time, true)}</td>
                      <td className="mono small">{event.details || ""}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            ) : <p>No audit events found.</p>
          )}
        </section>
      </main>
    </>
  );
}
