import { useEffect, useState } from "react";
import AuthPage from "./AuthPage.jsx";
import ChatPage from "./ChatPage.jsx";
import AdminPage from "./AdminPage.jsx";
import { clearSession, getToken } from "./api.js";

export default function App() {
  const [path, setPath] = useState(window.location.pathname);

  useEffect(() => {
    const updatePath = () => setPath(window.location.pathname);
    window.addEventListener("popstate", updatePath);
    return () => window.removeEventListener("popstate", updatePath);
  }, []);

  useEffect(() => {
    document.body.className = path.startsWith("/admin") ? "admin-body"
      : path === "/chat" ? "chat-body" : "auth-body";
  }, [path]);

  useEffect(() => {
    const protectedPath = path === "/chat" || path === "/admin" || path === "/admin/";
    if (protectedPath && !getToken()) {
      window.history.replaceState({}, "", "/login");
      setPath("/login");
    } else if (getToken() && (path === "/" || path === "/login")) {
      window.history.replaceState({}, "", "/chat");
      setPath("/chat");
    }
  }, [path]);

  const navigate = (to) => {
    window.history.pushState({}, "", to);
    setPath(to);
  };

  const logout = () => {
    clearSession();
    navigate("/login");
  };

  if (path === "/admin" || path === "/admin/") {
    if (!getToken()) return null;
    return <AdminPage onNavigate={navigate} onLogout={logout} />;
  }

  if (path === "/chat") {
    if (!getToken()) return null;
    return <ChatPage onNavigate={navigate} onLogout={logout} />;
  }

  if (path === "/" || path === "/login" || path === "/register") {
    if (getToken() && path !== "/register") return null;
    return <AuthPage mode={path === "/register" ? "register" : "login"} onNavigate={navigate} />;
  }

  return (
    <main className="auth-card">
      <h1>Page not found</h1>
      <p className="auth-footer"><a href="/login">Return to CertiChat</a></p>
    </main>
  );
}
