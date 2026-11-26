export function getToken() {
  return sessionStorage.getItem("cc_token") || localStorage.getItem("cc_token");
}

export function authHeaders(token = getToken()) {
  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };
}

export async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(getToken() ? { Authorization: `Bearer ${getToken()}` } : {}),
      ...options.headers,
    },
  });
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    const message = typeof data === "object" && data
      ? data.error || data.reason || `Request failed (${response.status})`
      : `Request failed (${response.status})`;
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return data;
}

export function saveSession(data) {
  const values = {
    cc_token: data.access_token,
    cc_user_id: String(data.user_id),
    cc_username: data.username,
    cc_is_admin: data.is_admin ? "1" : "0",
  };
  for (const [key, value] of Object.entries(values)) {
    sessionStorage.setItem(key, value);
    localStorage.setItem(key, value);
  }
}

export function clearSession() {
  sessionStorage.clear();
  for (const key of ["cc_token", "cc_user_id", "cc_username", "cc_is_admin"]) {
    localStorage.removeItem(key);
  }
}

export function formatTime(value, includeDate = false) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString([], includeDate
    ? { dateStyle: "short", timeStyle: "short" }
    : { hour: "2-digit", minute: "2-digit" });
}
