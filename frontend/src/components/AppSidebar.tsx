import { LayoutDashboard, Server, Bell, Terminal, Settings, Activity, Sun, Moon } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { useState, useEffect } from "react";

export function AppSidebar() {
  const location = useLocation();
  const [isDark, setIsDark] = useState(true);

  // Sync state with the actual HTML class on mount
  useEffect(() => {
    setIsDark(document.documentElement.classList.contains('dark'));
  }, []);

  const menuItems = [
    { title: "DASHBOARD", url: "/dashboard", icon: LayoutDashboard },
    { title: "INFRASTRUCTURE", url: "/servers", icon: Server },
    { title: "ALERT HISTORY", url: "/alerts", icon: Bell },
    { title: "AGENT SETUP", url: "/agent-setup", icon: Terminal },
    { title: "SYSTEM CONFIG", url: "/settings", icon: Settings },
  ];

  const handleThemeToggle = () => {
    if ((window as any).toggleTheme) {
      (window as any).toggleTheme();
      setIsDark(!isDark);
    }
  };

  return (
    <div className="w-[260px] min-w-[260px] h-screen bg-[#020617] dark:bg-[#020617] bg-white border-r border-slate-800 dark:border-slate-800 border-slate-200 flex flex-col shrink-0 fixed left-0 top-0 z-50 transition-colors duration-300">
      <div className="p-8 flex items-center gap-3">
        <Activity className="h-6 w-6 text-cyan-400" />
        <span className="text-xl font-black tracking-tighter italic text-cyan-400 uppercase drop-shadow-[0_0_10px_rgba(34,211,238,0.4)]">
          SERVER DOCTOR
        </span>
      </div>
      
      <nav className="flex-1 px-4 space-y-2 mt-4 overflow-y-auto custom-scrollbar">
        {menuItems.map((item) => (
          <Link
            key={item.title}
            to={item.url}
            className={`flex items-center gap-3 p-3 rounded-lg transition-all duration-200 ${
              location.pathname === item.url 
              ? 'bg-cyan-500/10 text-cyan-400 border-l-2 border-cyan-400 dark:bg-cyan-500/10 dark:text-cyan-400' 
              : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-300'
            }`}
          >
            <item.icon className={`h-5 w-5 ${location.pathname === item.url ? 'fill-cyan-400/20' : ''}`} />
            <span className="text-[10px] font-black tracking-widest uppercase">{item.title}</span>
          </Link>
        ))}
      </nav>

      {/* 🟢 TITANIUM FIX: The Theme Toggle Switch */}
      <div className="p-4 mt-auto border-t border-slate-800 dark:border-slate-800 border-slate-200">
        <button 
          onClick={handleThemeToggle}
          className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-100 dark:bg-slate-900 hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors duration-300 border border-slate-200 dark:border-slate-800 group"
        >
          <div className="flex items-center gap-3">
             {isDark ? (
                 <Moon className="h-4 w-4 text-cyan-400 fill-cyan-400/20 transition-transform group-hover:-rotate-12" />
             ) : (
                 <Sun className="h-4 w-4 text-orange-500 fill-orange-500/20 transition-transform group-hover:rotate-45" />
             )}
             <span className="text-[10px] font-black tracking-widest uppercase text-slate-600 dark:text-slate-400">
               {isDark ? 'DARK MODE' : 'LIGHT MODE'}
             </span>
          </div>
          
          <div className="relative w-8 h-4 bg-slate-300 dark:bg-slate-700 rounded-full overflow-hidden">
             <div className={`absolute top-0.5 w-3 h-3 rounded-full transition-all duration-300 ${isDark ? 'left-4 bg-cyan-400 shadow-[0_0_8px_#22d3ee]' : 'left-1 bg-orange-500 shadow-[0_0_8px_#f97316]'}`} />
          </div>
        </button>
      </div>
    </div>
  );
}
