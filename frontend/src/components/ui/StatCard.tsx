import React from 'react';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
  title: string;
  value: string;
  subValue?: string;
  icon: LucideIcon;
  color?: string;
}

export function StatCard({ title, value, subValue, icon: Icon, color = "text-blue-700 dark:text-blue-500" }: StatCardProps) {
  return (
    <div className="bg-white/70 dark:bg-slate-900/40 backdrop-blur-xl border border-slate-200 dark:border-slate-800 rounded-2xl p-6 hover:border-slate-300 transition-all duration-300 group">
      <div className="flex justify-between items-start mb-4">
        <div className="p-3 bg-slate-200/80 dark:bg-slate-800/50 rounded-xl group-hover:bg-slate-100 dark:group-hover:bg-slate-800 transition-colors">
          <Icon size={22} className={color} />
        </div>
        {subValue && (
          <span className="text-xs font-medium px-2 py-1 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-300 dark:border-slate-700">
            {subValue}
          </span>
        )}
      </div>
      <div>
        <h3 className="text-slate-600 dark:text-slate-400 text-sm font-medium mb-1">{title}</h3>
        <p className="text-2xl font-bold text-slate-900 dark:text-white tracking-tight font-mono">{value}</p>
      </div>
    </div>
  );
}
