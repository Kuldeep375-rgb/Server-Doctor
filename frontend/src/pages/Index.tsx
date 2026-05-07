import { useState, useEffect } from "react";
import {
  LayoutDashboard, Server, Bell, Terminal, Settings, Activity,
  Share2, Zap, LogOut, ScrollText,
  Search, User, HelpCircle, Maximize2, Key, Building2, Box, BrainCircuit,
  Sun, Moon
} from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";

const Index = ({ children }: { children: React.ReactNode }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const [isPaletteOpen, setIsPaletteOpen] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);

  // 1. Theme State Logic (Upgraded for Stability)
  const [isDark, setIsDark] = useState(() => {
    if (typeof window !== 'undefined') {
      const savedTheme = localStorage.getItem('server-doctor-theme');
      if (savedTheme) return savedTheme === 'dark';
      return window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    return true; // Default to dark for Server Doctor
  });

  // 2. Theme Sync Engine (Bulletproof)
  useEffect(() => {
    const root = document.documentElement;

    if (isDark) {
      root.classList.add('dark');
      root.classList.remove('light');
      root.style.colorScheme = 'dark'; // Ye OS aur scrollbars ko bhi explicitly dark banayega
      localStorage.setItem('server-doctor-theme', 'dark');
    } else {
      root.classList.remove('dark');
      root.classList.add('light');
      root.style.colorScheme = 'light'; // Light mode force karega
      localStorage.setItem('server-doctor-theme', 'light');
    }
  }, [isDark]);

  // Safely toggle based on previous state
  const handleThemeToggle = () => setIsDark((prev) => !prev);
  
  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen();
      setFullscreen(true);
    } else {
      document.exitFullscreen();
      setFullscreen(false);
    }
  };

  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setIsPaletteOpen((open) => !open);
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  const menuGroups = [
    {
      label: "CORE OPERATIONS",
      items: [
        { title: "EXECUTIVE DASHBOARD", url: "/dashboard", icon: LayoutDashboard },
        { title: "INFRASTRUCTURE ASSETS", url: "/servers", icon: Server },
        { title: "Service Manager", url: "/services", icon: Box },
        { title: "TELEMETRY STREAMS", url: "/logs", icon: ScrollText },
      ]
    },
    {
      label: "INTELLIGENCE LAYER",
      items: [
        { title: "PREDICTIVE ANALYTICS", url: "/analytics", icon: BrainCircuit },
        { title: "TOPOLOGY VISUALIZER", url: "/network", icon: Share2 },
        { title: "Automated Remediation", url: "/healing", icon: Zap },
        { title: "Command Center", url: "/terminal", icon: Terminal },
      ]
    },
    {
      label: "GOVERNANCE & ADMIN",
      items: [
        { title: "INCIDENT AUDIT LOGS", url: "/alerts", icon: Bell },
        { title: "LICENSE & COMPLIANCE", url: "/license", icon: Key },
        { title: "Organization Settings", url: "/profile", icon: Building2 },
        { title: "System Configuration", url: "/settings", icon: Settings },
      ]
    }
  ];

  const handleLogout = () => {
    toast.warning("Terminating Secure Session...");
    setTimeout(() => navigate("/login"), 1000);
  };

  return (
    <div className="flex min-h-screen w-full bg-slate-50 dark:bg-[#020617] text-slate-900 dark:text-slate-100 font-sans transition-colors duration-500">

      {/* SIDEBAR */}
      {!fullscreen && (
        <aside className="fixed left-0 top-0 z-[60] h-screen w-[240px] bg-white dark:bg-[#020617] border-r border-slate-200 dark:border-slate-800 flex flex-col shadow-sm transition-colors duration-500">
          <div className="p-6 flex items-center gap-3 border-b border-slate-100 dark:border-slate-800/50 transition-colors duration-500">
            <div className="p-2 bg-cyan-50 dark:bg-cyan-500/10 rounded-lg border border-cyan-200 dark:border-cyan-500/20 transition-colors duration-500">
               <Activity className="h-5 w-5 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" />
            </div>
            <div>
               <span className="text-base font-black tracking-tighter italic text-slate-900 dark:text-white uppercase block leading-none transition-colors duration-500">SERVER</span>
               <span className="text-[10px] font-bold tracking-[0.25em] text-cyan-600 dark:text-cyan-500 uppercase block leading-none mt-0.5 transition-colors duration-500">DOCTOR</span>
            </div>
          </div>

          <nav className="flex-1 px-3 py-4 overflow-y-auto space-y-5 custom-scrollbar">
            {menuGroups.map((group, idx) => (
              <div key={idx} className="space-y-0.5">
                <p className="px-3 text-[8px] font-black text-slate-400 dark:text-slate-500 uppercase tracking-widest mb-1.5 transition-colors duration-500">{group.label}</p>
                {group.items.map((item) => {
                  const isActive = location.pathname === item.url;
                  return (
                  <Link key={item.title} to={item.url} className={`flex items-center gap-3 px-3 py-2 rounded-md transition-all duration-300 group relative ${isActive ? 'bg-cyan-50 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 shadow-sm dark:shadow-none' : 'text-slate-500 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-white/[0.02] hover:text-slate-900 dark:hover:text-white'}`}>
                    {isActive && <div className="absolute left-0 top-1.5 bottom-1.5 w-0.5 bg-cyan-500 rounded-r-full transition-colors duration-500" />}
                    <item.icon className="h-3.5 w-3.5" />
                    <span className="text-[9px] font-bold tracking-widest uppercase transition-colors duration-500">{item.title}</span>
                  </Link>
                )})}
              </div>
            ))}
          </nav>

          <div className="p-3 border-t border-slate-100 dark:border-slate-800 space-y-1 transition-colors duration-500">
              <button onClick={handleLogout} className="w-full flex items-center gap-3 px-3 py-2 rounded-md text-red-500 hover:bg-red-50 dark:hover:bg-red-500/5 transition-all duration-300">
                  <LogOut className="h-3.5 w-3.5" />
                  <span className="text-[9px] font-bold tracking-widest uppercase">Terminate</span>
              </button>
          </div>
        </aside>
      )}

      {/* MAIN */}
      <div className={`flex-1 flex flex-col h-screen transition-all duration-500 ${!fullscreen ? 'ml-[240px]' : 'ml-0'}`}>
        {!fullscreen && (
          <header className="h-16 border-b border-slate-200 dark:border-white/5 bg-white/80 dark:bg-[#020617]/80 backdrop-blur-md flex items-center justify-between px-8 sticky top-0 z-50 transition-colors duration-500">
             <div className="flex items-center bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-1.5 w-72 text-slate-400 dark:text-slate-400 transition-colors duration-500 shadow-sm dark:shadow-none">
                <Search className="h-3.5 w-3.5" />
                <span className="text-[10px] uppercase font-bold tracking-widest ml-3 transition-colors duration-500">Search (Ctrl+K)</span>
             </div>

             <div className="flex items-center gap-4 transition-colors duration-500">
                <button onClick={handleThemeToggle} className="p-2 text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-500 transition-all duration-300">
                   {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                </button>
                <button onClick={toggleFullscreen} className="p-2 text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-500 transition-all duration-300">
                   <Maximize2 className="h-4 w-4" />
                </button>
                <div className="h-8 w-8 rounded-full bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 flex items-center justify-center transition-colors duration-500 shadow-sm dark:shadow-none">
                   <User className="h-4 w-4 text-cyan-600 dark:text-cyan-500 transition-colors duration-500" />
                </div>
             </div>
          </header>
        )}

        <main className="flex-1 overflow-y-auto p-8 bg-transparent custom-scrollbar transition-colors duration-500">
          <div className="w-full max-w-[1600px] mx-auto">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
};

export default Index;
