import Compliance from "./pages/Compliance";
import Register from "./pages/Register";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { useEffect, useState } from "react";
import { AuthProvider } from "@/context/AuthContext";
import ProtectedRoute from "@/components/ProtectedRoute";
import Index from "./pages/Index";
import Dashboard from "./pages/Dashboard";
import Servers from "./pages/Servers";
import Alerts from "./pages/Alerts";
import AgentSetup from "./pages/AgentSetup";
import Settings from "./pages/Settings";
import CommandCenter from "./pages/CommandCenter";
import ServiceManager from "./pages/ServiceManager";
import NetworkMap from "./pages/NetworkMap";
import AutoHealing from "./pages/AutoHealing";
import LogStreamer from "./pages/LogStreamer";
import AuditLogs from "./pages/AuditLogs";
import LicenseManager from "./pages/LicenseManager";
import UserProfile from "./pages/UserProfile";
import UserManagement from "./pages/UserManagement";
import Analytics from "./pages/Analytics";
import Help from "./pages/Help";
import Login from "./pages/Login";

const queryClient = new QueryClient();

const ThemeProvider = ({ children }: { children: React.ReactNode }) => {
  const [theme, setTheme] = useState(localStorage.getItem('server-doctor-theme') || 'dark');

  useEffect(() => {
    const root = window.document.documentElement;
    root.classList.remove('light', 'dark');
    root.classList.add(theme);
    localStorage.setItem('server-doctor-theme', theme);
  }, [theme]);

  useEffect(() => {
    (window as any).toggleTheme = () => {
      setTheme(prev => prev === 'dark' ? 'light' : 'dark');
    };
  }, []);

  return <>{children}</>;
};

const App = () => {

  useEffect(() => {
    const checkStatusInterval = setInterval(async () => {
      try {
        const res = await fetch(`http://${window.location.hostname}:8001/api/v1/license/status`);
        const data = await res.json();

        if (data.status === "LOCKED" && window.location.pathname !== "/register") {
          window.location.href = "/register";
        }
      } catch (e) {
        // silent
      }
    }, 15000);

    return () => clearInterval(checkStatusInterval);
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <AuthProvider>
          <TooltipProvider>
            <Sonner position="top-right" />
            <BrowserRouter>
              <Routes>
                <Route path="/" element={<Navigate to="/login" replace />} />
                <Route path="/login" element={<Login />} />
                <Route path="/dashboard" element={<ProtectedRoute><Index><Dashboard /></Index></ProtectedRoute>} />
                <Route path="/servers" element={<ProtectedRoute requiredPermission="servers"><Index><Servers /></Index></ProtectedRoute>} />
                <Route path="/logs" element={<ProtectedRoute><Index><LogStreamer /></Index></ProtectedRoute>} />
                <Route path="/network" element={<ProtectedRoute><Index><NetworkMap /></Index></ProtectedRoute>} />
                <Route path="/healing" element={<ProtectedRoute><Index><AutoHealing /></Index></ProtectedRoute>} />
                <Route path="/analytics" element={<ProtectedRoute><Index><Analytics /></Index></ProtectedRoute>} />
                <Route path="/audit" element={<ProtectedRoute><Index><AuditLogs /></Index></ProtectedRoute>} />
                <Route path="/license" element={<ProtectedRoute><Index><LicenseManager /></Index></ProtectedRoute>} />
                <Route path="/profile" element={<ProtectedRoute><Index><UserProfile /></Index></ProtectedRoute>} />
                <Route path="/user-management" element={<ProtectedRoute><Index><UserManagement /></Index></ProtectedRoute>} />
                <Route path="/help" element={<ProtectedRoute><Index><Help /></Index></ProtectedRoute>} />
                <Route path="/services" element={<ProtectedRoute><Index><ServiceManager /></Index></ProtectedRoute>} />
                <Route path="/terminal" element={<ProtectedRoute><Index><CommandCenter /></Index></ProtectedRoute>} />
                <Route path="/alerts" element={<ProtectedRoute><Index><Alerts /></Index></ProtectedRoute>} />
                <Route path="/agent-setup" element={<ProtectedRoute><Index><AgentSetup /></Index></ProtectedRoute>} />
                <Route path="/settings" element={<ProtectedRoute><Index><Settings /></Index></ProtectedRoute>} />
                <Route path="/register" element={<Register />} />
                <Route path="/compliance" element={<Compliance />} />
              </Routes>
            </BrowserRouter>
          </TooltipProvider>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
};

export default App;
