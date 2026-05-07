import { useLocation, useNavigate } from "react-router-dom";
import { Bell, ChevronRight, User, LogOut } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../ui/dropdown-menu";

const breadcrumbMap: Record<string, string> = {
  "/": "Dashboard",
  "/dashboard": "Dashboard",
  "/servers": "Servers & Agents",
  "/alerts": "System Alerts",
  "/agent-setup": "Agent Installation",
  "/settings": "Global Settings",
};

export function TopBar() {
  const location = useLocation();
  const navigate = useNavigate();
  const currentPage = breadcrumbMap[location.pathname] || "Monitoring";

  return (
    <header className="sticky top-0 z-30 flex items-center justify-between h-14 px-6 border-b border-slate-800 bg-[#020617]/80 backdrop-blur-xl">
      <div className="flex items-center gap-2 text-sm">
        <span className="text-slate-400 font-semibold text-xs uppercase tracking-wider">Server Doctor</span>
        <ChevronRight className="h-3 w-3 text-slate-600" />
        <span className="text-blue-400 font-medium">{currentPage}</span>
      </div>

      <div className="flex items-center gap-4">
        <div className="hidden sm:flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20">
          <div className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
          <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-tighter">Systems Operational</span>
        </div>

        <button onClick={() => navigate("/alerts")} className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-all">
          <Bell className="h-4 w-4" />
          <span className="absolute top-1 right-1 flex h-3 w-3 items-center justify-center rounded-full bg-red-600 text-[8px] font-bold text-white animate-bounce">2</span>
        </button>

        <DropdownMenu>
          <DropdownMenuTrigger>
            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-blue-500/20 text-blue-400 text-xs font-bold border border-blue-500/30">SA</div>
          </DropdownMenuTrigger>
          <DropdownMenuContent className="w-48 bg-slate-900">
            <DropdownMenuItem><div className="flex items-center gap-2 text-slate-300"><User size={14}/> Profile</div></DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => navigate("/login")}><div className="flex items-center gap-2 text-red-400"><LogOut size={14}/> Logout</div></DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}
