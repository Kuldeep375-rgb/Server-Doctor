import { createContext, useContext, useState, useEffect, ReactNode } from "react";
import { API_BASE } from "@/lib/api";


interface User {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: string;
  permissions: string[];
}

interface AuthContextType {
  user: User | null;
  token: string | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<{ success: boolean; message: string; mfa_required?: boolean; mfa_token?: string }>;
  verifyMfa: (mfa_token: string, code: string) => Promise<{ success: boolean; message: string }>;
  logout: () => void;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(localStorage.getItem("sd_token"));
  const [loading, setLoading] = useState(true);

  const fetchMe = async (activeToken: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/me`, {
        headers: { Authorization: `Bearer ${activeToken}` }
      });
      if (!res.ok) throw new Error("Session invalid");
      const data = await res.json();
      setUser(data);
    } catch (e) {
      localStorage.removeItem("sd_token");
      setToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      fetchMe(token);
    } else {
      setLoading(false);
    }
  }, []);

  const login = async (username: string, password: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();

      if (!res.ok) {
        // Offline expiry (2026-11-21): the licence gate answers a
        // blocked login with {code, message} ("License expired"),
        // not FastAPI's {detail} — read both so the Login page can
        // show the licence reason verbatim.
        return { success: false, message: data.detail || data.message || "Login failed" };
      }

      // Security Round (2026-11-18): MFA. The password step returns
      // a short-lived challenge token, not a session — the caller
      // must present a TOTP/backup code via verifyMfa().
      if (data.mfa_required) {
        return { success: false, message: "Enter the verification code from your authenticator app.", mfa_required: true, mfa_token: data.mfa_token };
      }

      localStorage.setItem("sd_token", data.access_token);
      setToken(data.access_token);
      setUser(data.user);
      return { success: true, message: "Login successful" };
    } catch (e) {
      return { success: false, message: "Server unreachable" };
    }
  };

  const verifyMfa = async (mfa_token: string, code: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/mfa/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mfa_token, code })
      });
      const data = await res.json();
      if (!res.ok) {
        return { success: false, message: data.detail || "Verification failed" };
      }
      localStorage.setItem("sd_token", data.access_token);
      setToken(data.access_token);
      setUser(data.user);
      return { success: true, message: "Login successful" };
    } catch (e) {
      return { success: false, message: "Server unreachable" };
    }
  };

  const logout = () => {
    // Security Round (2026-11-18): tell the server to blocklist
    // this session token — logout now ends the session server-side
    // instead of only clearing the browser. Best-effort: the local
    // session is cleared even if the call fails.
    try {
      const active = localStorage.getItem("sd_token");
      if (active) {
        fetch(`${API_BASE}/api/v1/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${active}` }
        }).catch(() => {});
      }
    } catch (e) {}
    localStorage.removeItem("sd_token");
    setToken(null);
    setUser(null);
  };

  const refreshUser = async () => {
    if (token) await fetchMe(token);
  };

  return (
    <AuthContext.Provider value={{ user, token, loading, login, verifyMfa, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
