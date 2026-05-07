import React from 'react';
import { LayoutDashboard, Server, Shield, Activity, Settings, Terminal } from 'lucide-react';

export function Sidebar() {
  return (
    <aside className="fixed left-0 top-0 h-screen w-64 border-r border-slate-800 bg-[#020817] flex flex-col z-50">
      <div className="p-6 flex items-center gap-3">
        <div className="bg-blue-600 p-2 rounded-lg shadow-[0_0_15px_rgba(37,99,235,0.3)]">
          <Shield size={24} className="text-white" />
        </div>
        <div>
          <h1 className="font-bold text-xl tracking-wider text-white">SENTINEL</h1>
          <p className="text-[10px] text-blue-400 font-mono">MASTERBRAIN 56.20</p>
        </div>
      </div>
      
      <nav className="flex-1 px-4 py-6 space-y-2">
        <div className="flex items-center gap-3 bg-blue-600/10 text-blue-400 p-3 rounded-xl border border-blue-600/20 cursor-pointer transition-all">
          <LayoutDashboard size={20} />
          <span className="font-medium">Dashboard</span>
        </div>
        <div className="flex items-center gap-3 text-slate-400 p-3 hover:bg-slate-800/50 hover:text-white rounded-xl transition-all cursor-pointer">
          <Server size={20} />
          <span>Agents</span>
        </div>
        <div className="flex items-center gap-3 text-slate-400 p-3 hover:bg-slate-800/50 hover:text-white rounded-xl transition-all cursor-pointer">
          <Terminal size={20} />
          <span>Logs</span>
        </div>
      </nav>

      <div className="p-4 border-t border-slate-800">
        <div className="bg-slate-900/50 rounded-lg p-3 border border-slate-800 flex items-center gap-3">
          <div className="relative">
            <div className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></div>
          </div>
          <span className="text-xs text-emerald-400 font-mono">SYSTEM ONLINE</span>
        </div>
      </div>
    </aside>
  );
}
