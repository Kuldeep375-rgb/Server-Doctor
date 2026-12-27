import { Activity, Server, Zap, Globe } from "lucide-react";

const stats = [
  { label: "Total Agents", value: "12", icon: Server, color: "text-blue-700 dark:text-blue-400", border: "border-blue-500/20", bg: "bg-blue-500/10" },
  { label: "System Load", value: "42%", icon: Zap, color: "text-amber-700 dark:text-amber-400", border: "border-amber-500/20", bg: "bg-amber-500/10" },
  { label: "Network I/O", value: "1.2 GB/s", icon: Globe, color: "text-emerald-700 dark:text-emerald-400", border: "border-emerald-500/20", bg: "bg-emerald-500/10" },
  { label: "Active Alerts", value: "0", icon: Activity, color: "text-slate-600 dark:text-slate-400", border: "border-slate-300/50 dark:border-slate-700/50", bg: "bg-slate-200/80 dark:bg-slate-800/50" },
];

export const StatsGrid = () => {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      {stats.map((stat) => (
        <div key={stat.label} className={`p-4 rounded-xl border ${stat.border} ${stat.bg} backdrop-blur-sm flex items-center justify-between`}>
          <div>
            <p className="text-[10px] uppercase font-bold text-slate-600 tracking-wider">{stat.label}</p>
            <h4 className="text-2xl font-black text-slate-900 dark:text-slate-100 mt-1">{stat.value}</h4>
          </div>
          <stat.icon className={`h-6 w-6 ${stat.color}`} />
        </div>
      ))}
    </div>
  );
};
