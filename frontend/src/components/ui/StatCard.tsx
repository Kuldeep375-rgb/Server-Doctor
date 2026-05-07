import React from 'react';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
  title: string;
  value: string;
  subValue?: string;
  icon: LucideIcon;
  color?: string;
}

export function StatCard({ title, value, subValue, icon: Icon, color = "text-blue-500" }: StatCardProps) {
  return (
    <div className="bg-slate-900/40 backdrop-blur-xl border border-slate-800 rounded-2xl p-6 hover:border-slate-700 transition-all duration-300 group">
      <div className="flex justify-between items-start mb-4">
        <div className="p-3 bg-slate-800/50 rounded-xl group-hover:bg-slate-800 transition-colors">
          <Icon size={22} className={color} />
        </div>
        {subValue && (
          <span className="text-xs font-medium px-2 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
            {subValue}
          </span>
        )}
      </div>
      <div>
        <h3 className="text-slate-400 text-sm font-medium mb-1">{title}</h3>
        <p className="text-2xl font-bold text-white tracking-tight font-mono">{value}</p>
      </div>
    </div>
  );
}
