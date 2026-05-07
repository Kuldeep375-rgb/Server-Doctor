import { Shield, User, Clock, Activity } from "lucide-react";

export default function AuditLogs() {
  const dummyAdminLogs = [
    { time: "2026-03-14 10:00:00", user: "ROOT_ADMIN", action: "System Login", ip: "192.168.56.1" },
    { time: "2026-03-13 14:30:22", user: "ROOT_ADMIN", action: "Modified Nginx Auto-Heal Policy", ip: "192.168.56.1" },
    { time: "2026-03-12 09:15:10", user: "SYSTEM", action: "Database Backup Completed", ip: "localhost" },
  ];

  return (
    <div className="space-y-6 pb-10 h-[calc(100vh-90px)] flex flex-col transition-colors duration-500">
      <div className="flex items-center justify-between shrink-0">
        <div>
           <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
              <Shield className="h-8 w-8 text-purple-600 dark:text-purple-400 transition-colors duration-500" /> System Audit Trails
           </h1>
           <p className="text-slate-500 mt-1 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Administrator activity and security access logs.</p>
        </div>
      </div>

      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-4 custom-scrollbar">
            {dummyAdminLogs.map((log, idx) => (
                <div key={idx} className="p-5 rounded-2xl border border-slate-100 dark:border-white/5 bg-slate-50 dark:bg-white/[0.02] hover:bg-slate-100 dark:hover:bg-white/[0.05] transition-all duration-300 flex items-center justify-between">
                    <div className="flex items-center gap-5">
                        <div className="p-3 rounded-xl bg-purple-100 dark:bg-purple-500/10 text-purple-600 dark:text-purple-400 transition-colors duration-500">
                            {log.user === 'SYSTEM' ? <Activity className="h-5 w-5" /> : <User className="h-5 w-5" />}
                        </div>
                        <div>
                            <h4 className="text-slate-900 dark:text-white font-bold text-sm tracking-wide transition-colors duration-500">{log.action}</h4>
                            <div className="flex items-center gap-3 mt-1 text-[10px] font-black uppercase tracking-widest text-slate-500 transition-colors duration-500">
                                <span className="text-purple-600 dark:text-purple-400 transition-colors duration-500">@{log.user}</span>
                                <span>•</span>
                                <span>IP: {log.ip}</span>
                                <span>•</span>
                                <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> {log.time}</span>
                            </div>
                        </div>
                    </div>
                </div>
            ))}
         </div>
      </div>
    </div>
  );
}
