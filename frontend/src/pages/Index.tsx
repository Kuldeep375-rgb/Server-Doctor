import { useState, useEffect, useRef } from "react";
import {
  LayoutDashboard, Server, Bell, Terminal, Settings, Activity,
  Share2, Zap, LogOut, ScrollText,
  Search, User, Maximize2, Minimize2, Key, Box, BrainCircuit,
  Sun, Moon, UserCog
} from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";

const Index = ({ children }: { children: React.ReactNode }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const searchInputRef = useRef<HTMLInputElement>(null);
  const { user, logout } = useAuth();

  const [fullscreen, setFullscreen] = useState(false);
  const [isProfileOpen, setIsProfileOpen] = useState(false);

  const [searchQuery, setSearchQuery] = useState("");
  const [showSearch, setShowSearch] = useState(false);

  const [isDark, setIsDark] = useState(() => {
    if (typeof window !== 'undefined') {
      const savedTheme = localStorage.getItem('server-doctor-theme');
      if (savedTheme) return savedTheme === 'dark';
      return window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    return true;
  });

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
      root.classList.remove('light');
      root.style.colorScheme = 'dark';
      localStorage.setItem('server-doctor-theme', 'dark');
    } else {
      root.classList.remove('dark');
      root.classList.add('light');
      root.style.colorScheme = 'light';
      localStorage.setItem('server-doctor-theme', 'light');
    }
  }, [isDark]);

  const handleThemeToggle = () => setIsDark((prev) => !prev);

  useEffect(() => {
    const handleFullscreenChange = () => {
      setFullscreen(!!document.fullscreenElement);
    };
    document.addEventListener("fullscreenchange", handleFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", handleFullscreenChange);
  }, []);

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(err => console.log(err));
    } else {
      if (document.exitFullscreen) {
        document.exitFullscreen();
      }
    }
  };

  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  // 🟢 Feature key -> route mapping. Used to filter sidebar by user permissions.
  const allMenuGroups = [
    {
      label: "CORE OPERATIONS",
      items: [
        { title: "EXECUTIVE DASHBOARD", url: "/dashboard", icon: LayoutDashboard, feature: "dashboard" },
        { title: "INFRASTRUCTURE ASSETS", url: "/servers", icon: Server, feature: "servers" },
        { title: "Service Manager", url: "/services", icon: Box, feature: "service_manager" },
        { title: "TELEMETRY STREAMS", url: "/logs", icon: ScrollText, feature: "telemetry" },
      ]
    },
    {
      label: "INTELLIGENCE LAYER",
      items: [
        { title: "PREDICTIVE ANALYTICS", url: "/analytics", icon: BrainCircuit, feature: "analytics" },
        { title: "TOPOLOGY VISUALIZER", url: "/network", icon: Share2, feature: "network" },
        { title: "Automated Remediation", url: "/healing", icon: Zap, feature: "healing" },
        { title: "Command Center", url: "/terminal", icon: Terminal, feature: "terminal" },
      ]
    },
    {
      label: "GOVERNANCE & ADMIN",
      items: [
        { title: "INCIDENT AUDIT LOGS", url: "/alerts", icon: Bell, feature: "alerts" },
        { title: "LICENSE & COMPLIANCE", url: "/license", icon: Key, feature: "license" },
        { title: "System Configuration", url: "/settings", icon: Settings, feature: "settings" },
      ]
    }
  ];

  const isAdmin = user?.role === "ADMINISTRATOR";
  const userPerms = user?.permissions || [];

  // 🟢 Filter: Admin sees everything. Others see only permitted features.
  const menuGroups = allMenuGroups
    .map(group => ({
      ...group,
      items: group.items.filter(item => isAdmin || userPerms.includes(item.feature))
    }))
    .filter(group => group.items.length > 0);

  if (isAdmin) {
    menuGroups.push({
      label: "GOVERNANCE & ADMIN",
      items: [{ title: "User Management", url: "/user-management", icon: UserCog, feature: "user_management" }]
    });
  }

  const allRoutes = menuGroups.flatMap(group => group.items);
  const filteredRoutes = allRoutes.filter(item =>
    item.title.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  const displayName = user?.full_name || user?.username || "User";
  const displayRole = user?.role || "USER";

  return (
    <div className="flex min-h-screen w-full bg-slate-50 dark:bg-[#020617] text-slate-900 dark:text-slate-100 font-sans transition-colors duration-500">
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
                  <span className="text-[9px] font-bold tracking-widest uppercase">Logout</span>
              </button>
          </div>
        </aside>
      )}

      <div className={`flex-1 flex flex-col h-screen transition-all duration-500 ${!fullscreen ? 'ml-[240px]' : 'ml-0'}`}>
        {!fullscreen && (
          <header className="relative h-16 border-b border-slate-200 dark:border-white/5 bg-white/80 dark:bg-[#020617]/80 backdrop-blur-md flex items-center justify-between px-8 sticky top-0 z-50 transition-colors duration-500">

             <div className="relative flex items-center w-72">
                <Search className="absolute left-3 h-3.5 w-3.5 text-slate-400" />
                <input
                  ref={searchInputRef}
                  type="text"
                  placeholder="Search (Ctrl+K)"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setShowSearch(true);
                  }}
                  onFocus={() => setShowSearch(true)}
                  onBlur={() => setTimeout(() => setShowSearch(false), 200)}
                  className="w-full bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-[11px] font-bold tracking-wider text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-1 focus:ring-cyan-500 transition-colors duration-500"
                />

                {showSearch && searchQuery && (
                  <div className="absolute top-full left-0 mt-2 w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden z-50">
                    {filteredRoutes.length > 0 ? (
                      <div className="py-2">
                        {filteredRoutes.map((route, idx) => (
                          <div
                            key={idx}
                            onClick={() => {
                              navigate(route.url);
                              setSearchQuery("");
                              setShowSearch(false);
                            }}
                            className="flex items-center gap-3 px-4 py-2 cursor-pointer hover:bg-cyan-50 dark:hover:bg-slate-800/80 text-slate-700 dark:text-slate-300 transition-colors"
                          >
                            <route.icon className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                            <span className="text-[10px] font-bold uppercase tracking-widest">{route.title}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="px-4 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
                        No results found
                      </div>
                    )}
                  </div>
                )}
             </div>

             <div className="flex items-center gap-4 transition-colors duration-500">
                <button onClick={handleThemeToggle} className="p-2 text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-500 transition-all duration-300">
                   {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                </button>
                <button onClick={toggleFullscreen} className="p-2 text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-500 transition-all duration-300">
                   {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
                </button>

                {/* 🟢 SIMPLIFIED Profile Dropdown: sirf naam/role + logout */}
                <div className="relative">
                  <button
                    onClick={() => setIsProfileOpen(!isProfileOpen)}
                    onBlur={() => setTimeout(() => setIsProfileOpen(false), 200)}
                    className="flex items-center gap-2 hover:opacity-80 transition-opacity focus:outline-none"
                  >
                    <div className="h-8 w-8 rounded-full bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 flex items-center justify-center shadow-sm dark:shadow-none">
                       <User className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />
                    </div>
                  </button>

                  {isProfileOpen && (
                    <div className="absolute right-0 mt-2 w-52 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl overflow-hidden z-50">
                      <button
                        onClick={() => navigate("/profile")}
                        className="w-full text-left px-4 py-3 bg-slate-50 dark:bg-slate-800/20 hover:bg-slate-100 dark:hover:bg-slate-800/40 border-b border-slate-100 dark:border-slate-800 transition-colors"
                      >
                        <p className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider">{displayName}</p>
                        <p className="text-[10px] text-slate-500 mt-0.5 uppercase tracking-widest font-semibold">{displayRole}</p>
                      </button>

                      <div className="py-1">
                        <button onClick={handleLogout} className="w-full text-left px-4 py-2.5 text-xs font-bold text-red-500 hover:bg-red-50 dark:hover:bg-red-500/10 flex items-center gap-3 transition-colors">
                          <LogOut className="h-4 w-4" /> Logout
                        </button>
                      </div>
                    </div>
                  )}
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
