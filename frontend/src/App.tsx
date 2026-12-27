import Compliance from "./pages/Compliance";
import Register from "./pages/Register";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route, Navigate, useLocation, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";
import { API_BASE } from "@/lib/api";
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
import SSLManager from "./pages/SSLManager";
import NetworkMap from "./pages/NetworkMap";
import AutoHealing from "./pages/AutoHealing";
import LogStreamer from "./pages/LogStreamer";
import AuditLogs from "./pages/AuditLogs";
import LicenseManager from "./pages/LicenseManager";
import UserProfile from "./pages/UserProfile";
import UserManagement from "./pages/UserManagement";
import Analytics from "./pages/Analytics";
import Help from "./pages/Help";
import Maintenance from "./pages/Maintenance";
import Backups from "./pages/Backups";
import MonthlyReport from "./pages/MonthlyReport";
import Patching from "./pages/Patching";
import ComplianceReport from "./pages/ComplianceReport";
import Telephony from "./pages/Telephony";
import NetworkDevices from "./pages/NetworkDevices";
import BackupMonitor from "./pages/BackupMonitor";
import BackupRestore from "./pages/BackupRestore";
import Security from "./pages/Security";
import Login from "./pages/Login";

const queryClient = new QueryClient();

const ThemeProvider = ({ children }: { children: React.ReactNode }) => {
  // Pre-paint theme only; ServerDoctorShell owns Dark/Light/System after mount.
  useEffect(() => {
    const saved = localStorage.getItem('server-doctor-theme');
    const dark = saved === 'dark' || saved === 'true' ||
      ((saved === 'system' || !saved) &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);
    const root = window.document.documentElement;
    root.classList.toggle('dark', dark);
    root.classList.toggle('light', !dark);
    root.style.colorScheme = dark ? 'dark' : 'light';
  }, []);

  return <>{children}</>;
};

const App = () => {

  // Licence activation gate (Workstream B, 2026-11-18): when the status
  // call says the server is not activated, every route except
  // /register redirects there — sign-in is unreachable until
  // activation, because the backend also returns 403 for the login
  // route. A failed status fetch (backend down) does not redirect, so
  // a dead backend never traps the operator on the activation page.
  const LicenseGateRedirect = () => {
    const location = useLocation();
    const navigate = useNavigate();
    const [leaseWarning, setLeaseWarning] = useState("");
    useEffect(() => {
      if (location.pathname === "/register") return;
      let cancelled = false;
      fetch(`${API_BASE}/api/v1/license/status`)
        .then((res) => res.json())
        .then((data) => {
          if (!cancelled && data.activated && data.lease_warning &&
              location.pathname !== "/login") {
            setLeaseWarning(`Licence verification due in ${data.lease_days_left} day(s).`);
          } else if (!cancelled) {
            setLeaseWarning("");
          }
          // Owner clarification 2026-12-20: only a never-activated
          // server goes to /register. Inactive/expired licences stay
          // on the login page, which shows the licence message; a
          // live session keeps running until it expires naturally.
          if (!cancelled && data.activated === false &&
              data.activation_reason === "not_activated") {
            navigate("/register", { replace: true });
          }
        })
        .catch(() => {});
      return () => { cancelled = true; };
    }, [location.pathname]);
    if (!leaseWarning) return null;
    return (
      <div className="fixed top-0 inset-x-0 z-[100] bg-amber-500 text-black text-center text-xs font-bold py-2 px-4">
        {leaseWarning}
      </div>
    );
  };

  // Activation is a hard gate by owner order — only a
  // never-activated server redirects to /register (2026-12-20);
  // inactive/expired/revoked stays on /login with the licence
  // message. The backend returns 403
  // LICENSE_NOT_ACTIVATED for the panel APIs and sign-in. The old
  // Phase 3 rule — licence state never locks the UI — no longer
  // applies; only new-node enrolment limits remain as described in
  // app/core/license.py for an activated server.
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <AuthProvider>
          <TooltipProvider>
            <Sonner position="top-right" />
            <BrowserRouter>
              <LicenseGateRedirect />
              <Routes>
                <Route path="/" element={<Navigate to="/login" replace />} />
                <Route path="/login" element={<Login />} />
                <Route path="/dashboard" element={<ProtectedRoute><Index><Dashboard /></Index></ProtectedRoute>} />
                <Route path="/servers" element={<ProtectedRoute requiredPermission="servers"><Index><Servers /></Index></ProtectedRoute>} />
                <Route path="/agent-updates" element={<Navigate to="/servers" replace />} />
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
                <Route path="/ssl" element={<ProtectedRoute requiredPermission="servers"><Index><SSLManager /></Index></ProtectedRoute>} />
                <Route path="/terminal" element={<ProtectedRoute><Index><CommandCenter /></Index></ProtectedRoute>} />
                <Route path="/alerts" element={<ProtectedRoute><Index><Alerts /></Index></ProtectedRoute>} />
                <Route path="/agent-setup" element={<ProtectedRoute><Index><AgentSetup /></Index></ProtectedRoute>} />
                <Route path="/settings" element={<ProtectedRoute><Index><Settings /></Index></ProtectedRoute>} />
                <Route path="/maintenance" element={<ProtectedRoute requiredPermission="servers"><Index><Maintenance /></Index></ProtectedRoute>} />
                <Route path="/monthly-report" element={<ProtectedRoute requiredPermission="report_dashboard"><Index><MonthlyReport /></Index></ProtectedRoute>} />
                <Route path="/patching" element={<ProtectedRoute requiredPermission="servers"><Index><Patching /></Index></ProtectedRoute>} />
                <Route path="/compliance-report" element={<ProtectedRoute requiredPermission="report_dashboard"><Index><ComplianceReport /></Index></ProtectedRoute>} />
                <Route path="/telephony" element={<ProtectedRoute requiredPermission="servers"><Index><Telephony /></Index></ProtectedRoute>} />
                <Route path="/network-devices" element={<ProtectedRoute requiredPermission="servers"><Index><NetworkDevices /></Index></ProtectedRoute>} />
                <Route path="/backup-monitor" element={<ProtectedRoute requiredPermission="servers"><Index><BackupMonitor /></Index></ProtectedRoute>} />
                <Route path="/backup-restore" element={<ProtectedRoute requiredPermission="servers"><Index><BackupRestore /></Index></ProtectedRoute>} />
                <Route path="/backups" element={<ProtectedRoute requiredPermission="settings"><Index><Backups /></Index></ProtectedRoute>} />
                <Route path="/security" element={<ProtectedRoute><Index><Security /></Index></ProtectedRoute>} />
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
