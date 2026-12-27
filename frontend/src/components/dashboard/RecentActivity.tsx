import { CheckCircle, AlertTriangle } from "lucide-react";

const activities = [
  { id: 1, msg: "Agent 56.10 connected", time: "2 min ago", type: "success" },
  { id: 2, msg: "Database cleanup completed", time: "15 min ago", type: "success" },
  { id: 3, msg: "High CPU usage on Node-04", time: "1 hr ago", type: "warning" },
];

export const RecentActivity = () => {
  return (
    <div className="p-6">
      <h3 className="text-sm font-bold uppercase tracking-widest text-slate-900 dark:text-slate-100 mb-4">Event Log</h3>
      <div className="space-y-4">
        {activities.map((item) => (
          <div key={item.id} className="flex items-start gap-3 pb-3 border-b border-slate-200 dark:border-slate-800 last:border-0">
            {item.type === "success" ? (
              <CheckCircle className="h-4 w-4 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="h-4 w-4 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
            )}
            <div>
              <p className="text-xs font-medium text-slate-600 dark:text-slate-300">{item.msg}</p>
              <p className="text-[10px] text-slate-600">{item.time}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
