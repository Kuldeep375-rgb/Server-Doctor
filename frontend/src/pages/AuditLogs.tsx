import { useState, useEffect } from "react";
import { Shield, User, Clock, Activity, Download, RefreshCw, Lock } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { toast } from "sonner";
import axios from "axios";

const API_BASE = `http://${window.location.hostname}:8001`;

interface AuditLog {
  timestamp: string;
  node_id: string;
  service: string;
  type: string;
  status: string;
  message: string;
}

export default function AuditLogs() {
  const { user, token } = useAuth();
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);

  const canDownload = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("report_audit");

  const fetchLogs = async () => {
    setLoading(true);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/audit/logs`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setLogs(res.data);
    } catch (e) {
      toast.error("Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 15000);
    return () => clearInterval(interval);
  }, []);

  const handleDownload = async () => {
    if (!canDownload) {
      toast.error("You don't have permission to download this report.");
      return;
    }
    const toastId = toast.loading("Exporting audit log...");
    try {
      const res = await axios.get(`${API_BASE}/api/v1/audit/export`, {
        responseType: 'blob',
        headers: { Authorization: `Bearer ${token}` }
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `ServerDoctor_Audit_Log.csv`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      toast.success("Audit log exported!", { id: toastId });
    } catch (error: any) {
      const msg = error?.response?.status === 403 ? "You don't have permission to download this report." : "Failed to export audit log.";
      toast.error(msg, { id: toastId });
    }
  };

  const statusColor = (status: string) => {
    if (status === "CRITICAL") return "bg-red-100 dark:bg-red-500/10 text-red-600 dark:text-red-400";
    if (status === "WARNING") return "bg-amber-100 dark:bg-amber-500/10 text-amber-600 dark:text-amber-400";
    if (status === "SUCCESS") return "bg-green-100 dark:bg-green-500/10 text-green-600 dark:text-green-400";
    return "bg-purple-100 dark:bg-purple-500/10 text-purple-600 dark:text-purple-400";
  };

  return (
    <div className="space-y-6 pb-10 h-[calc(100vh-90px)] flex flex-col transition-colors duration-500">
      <div className="flex items-center justify-between shrink-0">
        <div>
           <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
              <Shield className="h-8 w-8 text-purple-600 dark:text-purple-400 transition-colors duration-500" /> System Audit Trails
           </h1>
           <p className="text-slate-500 mt-1 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Real-time incident, service and system event logs.</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={fetchLogs} className="p-2.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-cyan-600 transition-colors">
            <RefreshCw className="h-4 w-4" />
          </button>
          <button
            onClick={handleDownload}
            disabled={!canDownload}
            title={canDownload ? "Export audit log as CSV" : "You don't have permission to download this report"}
            className="p-2.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-cyan-600 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {canDownload ? <Download className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
          </button>
        </div>
      </div>

      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-4 custom-scrollbar">
            {loading ? (
              <p className="text-center text-slate-400 text-xs font-bold uppercase py-8">Loading audit trail...</p>
            ) : logs.length === 0 ? (
              <p className="text-center text-slate-400 text-xs font-bold uppercase py-8">No audit events recorded yet.</p>
            ) : logs.map((log, idx) => (
                <div key={idx} className="p-5 rounded-2xl border border-slate-100 dark:border-white/5 bg-slate-50 dark:bg-white/[0.02] hover:bg-slate-100 dark:hover:bg-white/[0.05] transition-all duration-300 flex items-center justify-between">
                    <div className="flex items-center gap-5">
                        <div className={`p-3 rounded-xl transition-colors duration-500 ${statusColor(log.status)}`}>
                            {log.service === 'SYSTEM' ? <Activity className="h-5 w-5" /> : <User className="h-5 w-5" />}
                        </div>
                        <div>
                            <h4 className="text-slate-900 dark:text-white font-bold text-sm tracking-wide transition-colors duration-500">{log.message.split(" | ")[0]}</h4>
                            <div className="flex items-center gap-3 mt-1 text-[10px] font-black uppercase tracking-widest text-slate-500 transition-colors duration-500">
                                <span className="text-purple-600 dark:text-purple-400 transition-colors duration-500">@{log.node_id}</span>
                                <span>•</span>
                                <span>{log.service}</span>
                                <span>•</span>
                                <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> {log.timestamp}</span>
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
