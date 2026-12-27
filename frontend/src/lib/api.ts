// Shared API helpers for Server Doctor pages.
//
// The token lives in localStorage under `sd_token` (set by AuthContext on
// login). Every page that calls a permission-gated backend endpoint must send
// it as a Bearer token, or the backend answers 401. Use authHeaders() on
// every axios/fetch call to a gated endpoint; open endpoints (license status,
// analytics, remediation) do not need it.

export function apiBase(): string {
  // Integration (2026-11-16): the backend base URL is configurable at build
  // time with VITE_API_BASE (e.g. http://127.0.0.1:18001 for a fresh install
  // on new ports). Default is unchanged: same host as the page, port 8001.
  const configured = (import.meta.env.VITE_API_BASE as string | undefined) || "";
  if (configured) return configured.replace(/\/+$/, "");
  const protocol = typeof window !== "undefined" ? window.location.protocol : "http:";
  const hostname = typeof window !== "undefined" ? window.location.hostname : "127.0.0.1";
  // Port convention (2026-12-20 live bug): the frontend is served on
  // backend-port + 80 (8081->8001, 18081->18001). Deriving it means a
  // build that loses VITE_API_BASE still reaches the right backend
  // instead of silently calling a dead port and blanking every page.
  const pagePort = typeof window !== "undefined" ? Number(window.location.port) : 0;
  const backendPort = pagePort > 80 ? pagePort - 80 : 8001;
  return `${protocol}//${hostname}:${backendPort}`;
}

export const API_BASE = apiBase();

export function getToken(): string {
  try {
    return (
      localStorage.getItem("sd_token") || localStorage.getItem("token") || ""
    );
  } catch {
    return "";
  }
}

export function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}
