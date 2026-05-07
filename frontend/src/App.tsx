import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { useEffect, useState } from "react";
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
import ClientProfile from "./pages/ClientProfile";
import UserProfile from "./pages/UserProfile";
import Analytics from "./pages/Analytics";
import Help from "./pages/Help";
import Login from "./pages/Login";

const queryClient = new QueryClient();

// 🟢 TITANIUM FIX: Global Theme Manager
const ThemeProvider = ({ children }: { children: React.ReactNode }) => {
  const [theme, setTheme] = useState(localStorage.getItem('server-doctor-theme') || 'dark');

  useEffect(() => {
    const root = window.document.documentElement;
    root.classList.remove('light', 'dark');
    root.classList.add(theme);
    localStorage.setItem('server-doctor-theme', theme);
  }, [theme]);

  // Expose theme toggler to the window object so sidebar can trigger it easily
  useEffect(() => {
    (window as any).toggleTheme = () => {
      setTheme(prev => prev === 'dark' ? 'light' : 'dark');
    };
  }, []);

  return <>{children}</>;
};

const App = () => (
  <QueryClientProvider client={queryClient}>
    <ThemeProvider>
      <TooltipProvider>
        <Sonner position="top-right" />
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<Navigate to="/login" replace />} />
            <Route path="/login" element={<Login />} />
            <Route path="/dashboard" element={<Index><Dashboard /></Index>} />
            <Route path="/servers" element={<Index><Servers /></Index>} />
            <Route path="/logs" element={<Index><LogStreamer /></Index>} />
            <Route path="/network" element={<Index><NetworkMap /></Index>} />
            <Route path="/healing" element={<Index><AutoHealing /></Index>} />
            <Route path="/analytics" element={<Index><Analytics /></Index>} />
            <Route path="/audit" element={<Index><AuditLogs /></Index>} />
            <Route path="/license" element={<Index><LicenseManager /></Index>} />
            <Route path="/profile" element={<Index><ClientProfile /></Index>} />
            <Route path="/user-profile" element={<Index><UserProfile /></Index>} />
            <Route path="/help" element={<Index><Help /></Index>} />
            <Route path="/services" element={<Index><ServiceManager /></Index>} />
            <Route path="/terminal" element={<Index><CommandCenter /></Index>} />
            <Route path="/alerts" element={<Index><Alerts /></Index>} />
            <Route path="/agent-setup" element={<Index><AgentSetup /></Index>} />
            <Route path="/settings" element={<Index><Settings /></Index>} />
          </Routes>
        </BrowserRouter>
      </TooltipProvider>
    </ThemeProvider>
  </QueryClientProvider>
);

export default App;
