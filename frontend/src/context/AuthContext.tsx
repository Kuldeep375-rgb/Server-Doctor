import { createContext, useContext, useState, useEffect, ReactNode } from "react";

const API_BASE = `http://${window.location.hostname}:8001`;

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
  login: (username: string, password: string) => Promise<{ success: boolean; message: string }>;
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
        return { success: false, message: data.detail || "Login failed" };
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
    localStorage.removeItem("sd_token");
    setToken(null);
    setUser(null);
  };

  const refreshUser = async () => {
    if (token) await fetchMe(token);
  };

  return (
    <AuthContext.Provider value={{ user, token, loading, login, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
