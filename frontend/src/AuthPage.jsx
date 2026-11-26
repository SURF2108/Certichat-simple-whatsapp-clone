import { useState } from "react";
import { apiRequest, saveSession } from "./api.js";

function Logo() {
  return (
    <div className="auth-logo">
      <svg viewBox="0 0 48 48" width="52" height="52" fill="none" aria-hidden="true">
        <circle cx="24" cy="24" r="24" fill="#25D366" />
        <path d="M24 10a14 14 0 0 1 11.3 22.2l1.9 5.6-5.8-1.8A14 14 0 1 1 24 10z" fill="#fff" />
        <path d="M18 21h2m5 0h2m-9 4h8" stroke="#25D366" strokeWidth="1.8" strokeLinecap="round" />
      </svg>
      <span>CertiChat</span>
    </div>
  );
}

export default function AuthPage({ mode, onNavigate }) {
  const registering = mode === "register";
  const [form, setForm] = useState({ username: "", email: "", password: "", confirmation: "" });
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [busy, setBusy] = useState(false);

  const update = (event) => {
    setForm((current) => ({ ...current, [event.target.name]: event.target.value }));
  };

  const submit = async (event) => {
    event.preventDefault();
    setError("");
    setSuccess("");
    if (registering && form.password !== form.confirmation) {
      setError("Passwords do not match");
      return;
    }
    setBusy(true);
    try {
      if (registering) {
        await apiRequest("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({
            username: form.username.trim(),
            email: form.email.trim(),
            password: form.password,
          }),
        });
        setSuccess("Account created. You can now log in.");
        window.setTimeout(() => onNavigate("/login"), 800);
      } else {
        const data = await apiRequest("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username: form.username.trim(), password: form.password }),
        });
        saveSession(data);
        onNavigate("/chat");
      }
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-card">
      <Logo />
      <p className="auth-subtitle">
        {registering ? "Create your secure account" : "Secure certificate-based messaging"}
      </p>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {success && <div className="alert alert-success" role="status">{success}</div>}
      <form onSubmit={submit}>
        <label>
          Username
          <input name="username" value={form.username} onChange={update} required autoComplete="username" />
        </label>
        {registering && (
          <label>
            Email
            <input name="email" type="email" value={form.email} onChange={update} required autoComplete="email" />
          </label>
        )}
        <label>
          Password
          <input
            name="password"
            type="password"
            value={form.password}
            onChange={update}
            required
            minLength={registering ? 8 : undefined}
            autoComplete={registering ? "new-password" : "current-password"}
          />
        </label>
        {registering && (
          <label>
            Confirm password
            <input
              name="confirmation"
              type="password"
              value={form.confirmation}
              onChange={update}
              required
              autoComplete="new-password"
            />
          </label>
        )}
        <button className="btn btn-primary btn-full" type="submit" disabled={busy}>
          {busy ? (registering ? "Creating…" : "Logging in…") : registering ? "Create account" : "Log in"}
        </button>
      </form>
      <p className="auth-footer">
        {registering ? "Already have an account? " : "No account? "}
        <a
          href={registering ? "/login" : "/register"}
          onClick={(event) => {
            event.preventDefault();
            onNavigate(registering ? "/login" : "/register");
          }}
        >
          {registering ? "Log in" : "Register"}
        </a>
      </p>
    </main>
  );
}
