import { useState, useEffect } from "react";
import { BellRing, Download, Trash2, Search, ShieldAlert, AlertTriangle, CheckCircle2, Terminal, Eye, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { toast } from "sonner";
import axios from "axios";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

export default function IncidentForensics() {
  const [logs, setLogs] = useState<any[]>([]);
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [selectedRCA, setSelectedRCA] = useState<any>(null);

  const fetchLogs = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/audit/logs`);
      setLogs(Array.isArray(res.data) ? res.data : []);
    } catch (error) {
      console.error("Failed to fetch logs.");
    } finally { setLoading(false); }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 15000); // Sync every 15s (Zero load)
    return () => clearInterval(interval);
  }, []);

  // 🟢 ZERO-LOAD EXPORT TO CSV
  const exportToCSV = () => {
    if (logs.length === 0) return toast.error("No logs to export.");
    const headers = "Time,Node,Service,Type,Message,Status\n";
    const csvData = logs.map(l => `${l.timestamp},${l.node_id},${l.service},${l.type},"${l.message.split('|')[0]}",${l.status}`).join('\n');
    const blob = new Blob([headers + csvData], { type: 'text/csv' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Incident_Forensics_${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    toast.success("Audit Report Exported Successfully!");
  };

  // 🟢 CLEAR HISTORY API
  const clearHistory = async () => {
    if (!confirm("Are you sure you want to permanently delete all incident forensics? This cannot be undone.")) return;
    try {
      await axios.delete(`${API_BASE}/api/v1/audit/clear`);
      setLogs([]);
      toast.success("Database history wiped clean.");
    } catch (error) { toast.error("Failed to clear history."); }
  };

  // 🟢 SMART FILTERING
  const filteredLogs = logs.filter(log => {
    const s = search.toLowerCase();
    const matchesSearch = log.node_id?.toLowerCase().includes(s) || log.service?.toLowerCase().includes(s) || log.message?.toLowerCase().includes(s);
    if (!matchesSearch) return false;

    // Convert type to uppercase for safe matching
    const t = (log.type || "").toUpperCase();
    const st = (log.status || "").toUpperCase();

    if (filter === "CRITICAL") return t.includes("CRASH") || t.includes("HALTED") || t.includes("CRITICAL") || st.includes("CRITICAL");
    if (filter === "WARNING") return t.includes("WARNING") || st.includes("WARNING") || t.includes("DELETED");
    if (filter === "RECOVERY") return t.includes("SUCCESS") || st.includes("RECOVERY");

    return true; // ALL
  });

  return (
    <div className="space-y-6 pb-10 h-[calc(100vh-90px)] flex flex-col transition-colors duration-500">
      {/* HEADER SECTION */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 shrink-0 transition-colors duration-500">
        <div>
           <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
              <BellRing className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Incident Audit Logs
           </h1>
           <p className="text-slate-500 mt-1 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Automated recovery logs & critical events.</p>
        </div>

        <div className="flex items-center gap-3">
            <Button onClick={exportToCSV} variant="outline" className="border-cyan-200 dark:border-cyan-500/30 text-cyan-600 dark:text-cyan-400 hover:bg-cyan-50 dark:hover:bg-cyan-500/10 hover:text-cyan-700 dark:hover:text-cyan-300 bg-white dark:bg-transparent font-black uppercase text-[10px] tracking-widest h-10 px-6 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none">
                <Download className="h-4 w-4 mr-2" /> Export Report
            </Button>
            <Button onClick={clearHistory} variant="outline" className="border-red-200 dark:border-red-500/30 text-red-600 dark:text-red-500 hover:bg-red-50 dark:hover:bg-red-500/10 hover:text-red-700 dark:hover:text-red-400 bg-white dark:bg-transparent font-black uppercase text-[10px] tracking-widest h-10 px-6 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none">
                <Trash2 className="h-4 w-4 mr-2" /> Clear History
            </Button>
        </div>
      </div>

      {/* FILTER & SEARCH BAR */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-4 rounded-2xl flex justify-between items-center shrink-0 shadow-md dark:shadow-lg transition-colors duration-500">
          <div className="flex gap-2">
              {["ALL", "CRITICAL", "WARNING", "RECOVERY"].map(f => (
                  <button key={f} onClick={() => setFilter(f)} className={`px-5 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 ${filter === f ? 'bg-cyan-600 dark:bg-white/10 text-white shadow-md dark:shadow-none' : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-300'}`}>
                      {f}
                  </button>
              ))}
          </div>
          <div className="relative">
              <Search className="h-4 w-4 absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-400 dark:text-slate-500 transition-colors duration-500" />
              <input type="text" placeholder="Search logs..." value={search} onChange={(e) => setSearch(e.target.value)} className="bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/5 text-sm text-slate-900 dark:text-white pl-10 pr-4 py-2 rounded-xl outline-none focus:border-cyan-400 dark:focus:border-cyan-500/50 w-64 transition-all duration-300" />
          </div>
      </div>

      {/* FORENSICS LIST */}
      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-4 custom-scrollbar">
            {loading ? (
                <div className="text-center text-slate-500 text-sm italic py-20 animate-pulse transition-colors duration-500">Scanning forensics database...</div>
            ) : filteredLogs.length === 0 ? (
                <div className="text-center text-slate-500 dark:text-slate-600 text-sm italic py-20 transition-colors duration-500">No incident logs found matching this criteria.</div>
            ) : filteredLogs.map((log, idx) => {
                const type = (log.type || "UNKNOWN").toUpperCase();
                const status = (log.status || "").toUpperCase();

                const isCritical = type.includes("CRASH") || type.includes("HALTED") || type.includes("CRITICAL") || status.includes("CRITICAL");
                const isWarning = type.includes("WARNING") || status.includes("WARNING");
                const isRecovery = type.includes("SUCCESS") || status.includes("RECOVERY");

                return (
                <div key={idx} className={`p-5 rounded-2xl border transition-all duration-300 flex items-center justify-between group ${isCritical ? 'bg-red-50 dark:bg-red-950/10 border-red-200 dark:border-red-500/10 hover:border-red-300 dark:hover:border-red-500/30' : isWarning ? 'bg-orange-50 dark:bg-orange-950/10 border-orange-200 dark:border-orange-500/10 hover:border-orange-300 dark:hover:border-orange-500/30' : isRecovery ? 'bg-green-50 dark:bg-green-950/10 border-green-200 dark:border-green-500/10 hover:border-green-300 dark:hover:border-green-500/30' : 'bg-slate-50 dark:bg-white/[0.02] border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/10'}`}>
                    <div className="flex items-center gap-5">
                        <div className={`p-3 rounded-xl transition-colors duration-500 ${isCritical ? 'bg-red-100 dark:bg-red-500/10 text-red-600 dark:text-red-500' : isWarning ? 'bg-orange-100 dark:bg-orange-500/10 text-orange-600 dark:text-orange-500' : isRecovery ? 'bg-green-100 dark:bg-green-500/10 text-green-600 dark:text-green-500' : 'bg-slate-200 dark:bg-slate-500/10 text-slate-500 dark:text-slate-400'}`}>
                            {isCritical ? <ShieldAlert className="h-6 w-6" /> : isWarning ? <AlertTriangle className="h-6 w-6" /> : isRecovery ? <CheckCircle2 className="h-6 w-6" /> : <Terminal className="h-6 w-6" />}
                        </div>
                        <div>
                            <div className="flex items-center gap-3 mb-1">
                                <h4 className="text-slate-900 dark:text-white font-bold text-sm tracking-wide transition-colors duration-500">{log.message?.split('|')[0] || "Unknown Event"}</h4>
                                <Badge variant="outline" className="text-[9px] border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 bg-slate-100 dark:bg-black/50 transition-colors duration-500">{log.timestamp}</Badge>
                            </div>
                            <div className="flex items-center gap-3 text-[10px] font-black uppercase tracking-widest text-slate-500 transition-colors duration-500">
                                <span className="text-cyan-600 dark:text-cyan-400 transition-colors duration-500">@{log.node_id}</span>
                                <span className="text-slate-300 dark:text-slate-600">•</span>
                                <span className="text-slate-600 dark:text-slate-400 transition-colors duration-500">SRV: {log.service}</span>
                                <span className="text-slate-300 dark:text-slate-600">•</span>
                                <span className={`transition-colors duration-500 ${isCritical ? 'text-red-600 dark:text-red-400' : isWarning ? 'text-orange-600 dark:text-orange-400' : 'text-green-600 dark:text-green-400'}`}>{type.replace(/_/g, ' ')}</span>
                            </div>
                        </div>
                    </div>
                    {/* VIEW LOGS BUTTON */}
                    <div className="opacity-0 group-hover:opacity-100 transition-all duration-300 flex items-center">
                        <Button onClick={() => setSelectedRCA(log)} variant="ghost" className="border border-slate-200 dark:border-white/10 text-slate-700 dark:text-white font-black uppercase text-[9px] tracking-widest rounded-lg px-4 bg-white dark:bg-transparent hover:bg-slate-100 dark:hover:bg-white/10 shadow-sm dark:shadow-none">
                            <Eye className="h-3.5 w-3.5 mr-2" /> View Logs
                        </Button>
                    </div>
                </div>
            )})}
         </div>
      </div>

      {/* 🟢 RCA / LOG VIEWER MODAL */}
      <Dialog open={!!selectedRCA} onOpenChange={() => setSelectedRCA(null)}>
        <DialogContent className="bg-white dark:bg-[#020617] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white max-w-4xl rounded-[2.5rem] p-0 overflow-hidden shadow-2xl dark:shadow-[0_0_50px_rgba(0,0,0,0.8)] transition-colors duration-500">
            <div className="p-6 border-b border-slate-200 dark:border-white/5 bg-slate-50 dark:bg-[#0B1120] flex justify-between items-start transition-colors duration-500">
                <div>
                    <DialogTitle className="text-xl font-black italic uppercase tracking-tighter flex items-center gap-3 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
                        <Terminal className="h-5 w-5" /> Root Cause Log Viewer
                    </DialogTitle>
                    <DialogDescription className="text-slate-500 text-[10px] font-black uppercase tracking-widest mt-1 transition-colors duration-500">
                        Detailed Event Trace for @{selectedRCA?.node_id}
                    </DialogDescription>
                </div>
                <Badge className={`border-none px-3 py-1 italic font-black text-[10px] transition-colors duration-500 ${selectedRCA?.type.includes("CRASH") ? 'bg-red-100 dark:bg-red-500/20 text-red-600 dark:text-red-400' : selectedRCA?.type.includes("SUCCESS") ? 'bg-green-100 dark:bg-green-500/20 text-green-600 dark:text-green-400' : 'bg-orange-100 dark:bg-orange-500/20 text-orange-600 dark:text-orange-400'}`}>
                    {selectedRCA?.type}
                </Badge>
            </div>

            <div className="p-8 space-y-4 bg-slate-100 dark:bg-black/60 transition-colors duration-500">
                <div className="flex justify-between items-center bg-white dark:bg-white/5 p-4 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500 shadow-sm dark:shadow-none">
                    <div>
                        <p className="text-[8px] font-black text-slate-500 uppercase transition-colors duration-500">Service Targeted</p>
                        <p className="text-sm font-mono text-cyan-600 dark:text-cyan-400 font-bold uppercase tracking-widest transition-colors duration-500">{selectedRCA?.service}</p>
                    </div>
                    <div className="text-right">
                        <p className="text-[8px] font-black text-slate-500 uppercase transition-colors duration-500">Timestamp</p>
                        <p className="text-sm font-mono text-slate-900 dark:text-white font-bold transition-colors duration-500">{selectedRCA?.timestamp}</p>
                    </div>
                </div>

                <div className="space-y-2">
                    <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest transition-colors duration-500">Deep Execution Logs (Stdout/Stderr)</label>
                    <div className="bg-slate-50 dark:bg-[#0a0a0a] border border-slate-300 dark:border-slate-800 rounded-2xl p-6 font-mono text-xs text-slate-800 dark:text-slate-300 h-[300px] overflow-y-auto custom-scrollbar leading-relaxed whitespace-pre-wrap shadow-inner transition-colors duration-500">
                        {String(selectedRCA?.message || "").includes('|')
                            ? String(selectedRCA?.message).split('|').slice(1).join('|').trim()
                            : String(selectedRCA?.message || "No stacktrace recorded for this event.")}
                    </div>
                </div>
            </div>

            <div className="p-5 bg-slate-50 dark:bg-[#0B1120] border-t border-slate-200 dark:border-white/5 flex justify-end transition-colors duration-500">
                <Button onClick={() => setSelectedRCA(null)} className="bg-slate-800 hover:bg-slate-700 text-white font-black uppercase text-[10px] tracking-widest px-8 rounded-xl shadow-md transition-all duration-300">
                    Close Viewer
                </Button>
            </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
