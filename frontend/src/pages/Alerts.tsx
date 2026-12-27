import { useState, useEffect } from "react";
import { Download, Trash2, Search, ShieldAlert, AlertTriangle, CheckCircle2, Terminal, Eye, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";


export default function IncidentForensics() {
  const [logs, setLogs] = useState<any[]>([]);
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [selectedRCA, setSelectedRCA] = useState<any>(null);
  // Phase 4: delivery log + dead-letter queue (blueprint 10.5/10.6).
  // Every alert attempt is recorded with its outcome; failed
  // deliveries retry with backoff and, after the last attempt, wait
  // here for a manual retry or discard.
  const [tab, setTab] = useState("INCIDENTS");
  const [deliveries, setDeliveries] = useState<any[]>([]);
  const [deadLetter, setDeadLetter] = useState<any[]>([]);
  const [deadLetterCount, setDeadLetterCount] = useState(0);
  const [deliveryFilter, setDeliveryFilter] = useState("ALL");
  // Channel fallback + escalation re-notify (2026-11-18, blueprint
  // 10.6): open escalations with acknowledge, and the admin settings
  // for fallback chains and per-severity repeat intervals.
  const [escalations, setEscalations] = useState<any[]>([]);
  const [fallbackCfg, setFallbackCfg] = useState<{enabled: boolean; chains: Record<string, string[]>}>({enabled: true, chains: {EMAIL: ["WEBHOOK", "TELEGRAM"], WEBHOOK: ["TELEGRAM"], TELEGRAM: ["WEBHOOK"], WHATSAPP: ["WEBHOOK", "TELEGRAM"]}});
  const [escCfg, setEscCfg] = useState<{enabled: boolean; first_delay_minutes: Record<string, number>; repeat_minutes: Record<string, number>; max_repeats: number; cap_note: string}>({enabled: true, first_delay_minutes: {critical: 30, warning: 120}, repeat_minutes: {critical: 60, warning: 240}, max_repeats: 5, cap_note: ""});
  const [savingSettings, setSavingSettings] = useState(false);

  const fetchDeliveries = async () => {
    try {
      const params = deliveryFilter === "ALL" ? "" : `?status=${deliveryFilter.toLowerCase()}`;
      const res = await axios.get(`${API_BASE}/api/v1/alerts/deliveries${params}`, { headers: authHeaders() });
      setDeliveries(Array.isArray(res.data?.deliveries) ? res.data.deliveries : []);
    } catch (error) {
      console.error("Failed to fetch delivery log.");
    }
  };

  const fetchDeadLetter = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/alerts/dead-letter`, { headers: authHeaders() });
      setDeadLetter(Array.isArray(res.data?.dead_letter) ? res.data.dead_letter : []);
      setDeadLetterCount(res.data?.count ?? 0);
    } catch (error) {
      console.error("Failed to fetch dead-letter queue.");
    }
  };

  const retryDeadLetter = async (id: number) => {
    try {
      await axios.post(`${API_BASE}/api/v1/alerts/dead-letter/${id}/retry`, {}, { headers: authHeaders() });
      toast.success("Delivery queued for retry.");
      fetchDeadLetter(); fetchDeliveries();
    } catch (error) { toast.error("Failed to retry delivery."); }
  };

  const discardDeadLetter = async (id: number) => {
    if (!confirm("Discard this failed delivery? It stays visible in the delivery log as discarded.")) return;
    try {
      await axios.post(`${API_BASE}/api/v1/alerts/dead-letter/${id}/discard`, {}, { headers: authHeaders() });
      toast.success("Delivery discarded.");
      fetchDeadLetter(); fetchDeliveries();
    } catch (error) { toast.error("Failed to discard delivery."); }
  };

  const fetchEscalations = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/alerts/escalations`, { headers: authHeaders() });
      setEscalations(Array.isArray(res.data?.escalations) ? res.data.escalations : []);
    } catch (error) {
      console.error("Failed to fetch escalations.");
    }
  };

  const acknowledgeEscalation = async (id: number) => {
    try {
      await axios.post(`${API_BASE}/api/v1/alerts/escalations/${id}/acknowledge`, {}, { headers: authHeaders() });
      toast.success("Escalation acknowledged. No further reminders will be sent.");
      fetchEscalations();
    } catch (error) { toast.error("Failed to acknowledge escalation."); }
  };

  const fetchNotifSettings = async () => {
    try {
      const fb = await axios.get(`${API_BASE}/api/v1/alerts/fallback-config`, { headers: authHeaders() });
      if (fb.data?.status === "success") setFallbackCfg({enabled: fb.data.enabled, chains: fb.data.chains});
      const ec = await axios.get(`${API_BASE}/api/v1/alerts/escalation-config`, { headers: authHeaders() });
      if (ec.data?.status === "success") setEscCfg({enabled: ec.data.enabled, first_delay_minutes: ec.data.first_delay_minutes, repeat_minutes: ec.data.repeat_minutes, max_repeats: ec.data.max_repeats, cap_note: ec.data.cap_note || ""});
    } catch (error) {
      console.error("Failed to fetch notification settings.");
    }
  };

  const saveNotifSettings = async () => {
    setSavingSettings(true);
    try {
      const fb = await axios.put(`${API_BASE}/api/v1/alerts/fallback-config`, fallbackCfg, { headers: authHeaders() });
      if (fb.data?.status !== "success") throw new Error(fb.data?.message || "Failed to save fallback chains.");
      const ec = await axios.put(`${API_BASE}/api/v1/alerts/escalation-config`, {enabled: escCfg.enabled, first_delay_minutes: escCfg.first_delay_minutes, repeat_minutes: escCfg.repeat_minutes, max_repeats: escCfg.max_repeats}, { headers: authHeaders() });
      if (ec.data?.status !== "success") throw new Error(ec.data?.message || "Failed to save escalation settings.");
      setEscCfg((c) => ({...c, cap_note: ec.data.cap_note || c.cap_note}));
      toast.success("Notification settings saved.");
    } catch (error: any) { toast.error(error?.message || "Failed to save notification settings."); }
    finally { setSavingSettings(false); }
  };

  const chainText = (ch: string) => (fallbackCfg.chains[ch] || []).join(", ");
  const setChainText = (ch: string, value: string) => {
    const list = value.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
    setFallbackCfg((c) => ({...c, chains: {...c.chains, [ch]: list}}));
  };
  const setEscMinutes = (field: "first_delay_minutes" | "repeat_minutes", severity: string, value: string) => {
    const n = Math.max(1, parseInt(value || "1", 10) || 1);
    setEscCfg((c) => ({...c, [field]: {...c[field], [severity]: n}}));
  };

  /* Display rule: incident type codes never render raw — a silent node
     reads as "Server stopped reporting" / "Server unreachable", never
     STALE / UNKNOWN. Mirrors the backend plain-language labels. */
  const PLAIN_TYPE: Record<string, string> = {
    NODE_STALE: "Server stopped reporting",
    NODE_UNKNOWN: "Server unreachable",
    NODE_OFFLINE: "Server went offline",
    NODE_ONLINE: "Server back online",
  };
  const plainType = (t: string) => PLAIN_TYPE[t] || t.replace(/_/g, " ");

  const fetchLogs = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/audit/logs`, { headers: authHeaders() });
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

  useEffect(() => {
    fetchDeliveries();
    fetchDeadLetter();
    fetchEscalations();
    fetchNotifSettings();
  }, [tab, deliveryFilter]);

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
      await axios.delete(`${API_BASE}/api/v1/audit/clear`, { headers: authHeaders() });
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
      {/* HEADER SECTION — slim row; actions kept, big title removed */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 shrink-0 transition-colors duration-500">
        <div className="flex items-center gap-3">
            <Button onClick={exportToCSV} variant="outline" className="border-cyan-200 dark:border-cyan-500/30 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-50 dark:hover:bg-cyan-700/10 hover:text-cyan-700 dark:hover:text-cyan-300 bg-white dark:bg-transparent font-black uppercase text-[10px] tracking-widest h-10 px-6 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none">
                <Download className="h-4 w-4 mr-2" /> Export Report
            </Button>
            <Button onClick={clearHistory} variant="outline" className="border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-500 hover:bg-red-50 dark:hover:bg-red-500/10 hover:text-red-700 dark:hover:text-red-400 bg-white dark:bg-transparent font-black uppercase text-[10px] tracking-widest h-10 px-6 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none">
                <Trash2 className="h-4 w-4 mr-2" /> Clear History
            </Button>
        </div>
      </div>

      {/* Phase 4: Incidents / Delivery Log / Dead Letter tabs. The
          delivery log is the proof surface for every alert attempt;
          the dead-letter queue holds deliveries that failed all
          retries until they are retried or discarded. */}
      <div className="flex gap-2 shrink-0">
          {["INCIDENTS", "DELIVERIES", "DEAD LETTER", "ESCALATIONS"].map(t => (
              <button key={t} onClick={() => setTab(t)} className={`px-5 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 ${tab === t ? 'bg-cyan-700 dark:bg-white/10 text-white shadow-md dark:shadow-none' : 'text-slate-600 hover:text-slate-900 dark:hover:text-slate-300'}`}>
                  {t}{t === "DEAD LETTER" && deadLetterCount > 0 ? ` (${deadLetterCount})` : ""}{t === "ESCALATIONS" && escalations.filter(e => e.status === 'open').length > 0 ? ` (${escalations.filter(e => e.status === 'open').length})` : ""}
              </button>
          ))}
          {tab === "DELIVERIES" && (
              <select value={deliveryFilter} onChange={(e) => setDeliveryFilter(e.target.value)} className="ml-auto bg-white dark:bg-black/50 border border-slate-200 dark:border-white/5 text-[10px] font-black uppercase tracking-widest text-slate-600 rounded-lg px-3 py-2 outline-none">
                  {["ALL", "SENT", "FAILED", "PENDING_RETRY", "FALLBACK", "DEAD_LETTER", "SUPPRESSED", "MUTED", "DISCARDED"].map(s => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}
              </select>
          )}
      </div>

      {/* Notification settings — channel fallback chains + escalation
          re-notify (blueprint 10.6). Chains are tried in order when a
          channel fails after its retries; a channel is never tried
          twice for the same notification. Unacknowledged incidents
          are re-notified at the interval below, up to the repeat cap. */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5 shadow-md dark:shadow-lg shrink-0 transition-colors duration-500">
        <div className="flex items-center justify-between flex-wrap gap-3">
          <div>
            <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">Notification Fallback &amp; Escalation</h3>
            <p className="text-[11px] text-slate-600 mt-1">If a channel fails after its retries, the alert is tried on the next channel in its chain. Unacknowledged incidents are re-notified until they are acknowledged or resolved.</p>
          </div>
          <Button onClick={saveNotifSettings} disabled={savingSettings} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest px-6 h-10 rounded-xl">{savingSettings ? "Saving..." : "Save Settings"}</Button>
        </div>
        <div className="grid md:grid-cols-2 gap-6 mt-4">
          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest">Fallback chains (comma-separated, in order)</label>
            {["EMAIL", "WEBHOOK", "TELEGRAM", "WHATSAPP"].map(ch => (
              <div key={ch} className="flex items-center gap-2">
                <span className="w-24 shrink-0 text-[10px] font-black uppercase tracking-widest text-slate-600">{ch} fails →</span>
                <input type="text" value={chainText(ch)} onChange={(e) => setChainText(ch, e.target.value)} placeholder="WEBHOOK, TELEGRAM" className="flex-1 bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl px-3 py-2 text-xs text-slate-900 dark:text-white outline-none focus:border-cyan-500" />
              </div>
            ))}
            <label className="flex items-center gap-2 text-[11px] font-medium text-slate-600 pt-1">
              <input type="checkbox" checked={fallbackCfg.enabled} onChange={(e) => setFallbackCfg(c => ({...c, enabled: e.target.checked}))} />
              Fallback enabled
            </label>
          </div>
          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest">Escalation re-notify (minutes)</label>
            {([["critical", "Critical"], ["warning", "Warning"]] as const).map(([sev, label]) => (
              <div key={sev} className="flex items-center gap-2">
                <span className="w-24 shrink-0 text-[10px] font-black uppercase tracking-widest text-slate-600">{label}</span>
                <input type="number" min={1} value={escCfg.first_delay_minutes[sev] ?? ""} onChange={(e) => setEscMinutes("first_delay_minutes", sev, e.target.value)} className="w-20 bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl px-3 py-2 text-xs text-slate-900 dark:text-white outline-none focus:border-cyan-500" />
                <span className="text-[11px] text-slate-600">min to first reminder,</span>
                <input type="number" min={1} value={escCfg.repeat_minutes[sev] ?? ""} onChange={(e) => setEscMinutes("repeat_minutes", sev, e.target.value)} className="w-20 bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl px-3 py-2 text-xs text-slate-900 dark:text-white outline-none focus:border-cyan-500" />
                <span className="text-[11px] text-slate-600">min between reminders</span>
              </div>
            ))}
            <div className="flex items-center gap-2 pt-1">
              <span className="text-[11px] font-medium text-slate-600">Max reminders per incident</span>
              <input type="number" min={0} max={24} value={escCfg.max_repeats} onChange={(e) => setEscCfg(c => ({...c, max_repeats: Math.max(0, Math.min(24, parseInt(e.target.value || "0", 10) || 0))}))} className="w-20 bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl px-3 py-2 text-xs text-slate-900 dark:text-white outline-none focus:border-cyan-500" />
              <label className="flex items-center gap-2 text-[11px] font-medium text-slate-600 ml-2">
                <input type="checkbox" checked={escCfg.enabled} onChange={(e) => setEscCfg(c => ({...c, enabled: e.target.checked}))} />
                Escalation enabled
              </label>
            </div>
            <p className="text-[11px] text-slate-600 italic">{escCfg.cap_note || `At most ${escCfg.max_repeats} reminders per incident — after that the incident stays open on the dashboard but no more messages are sent.`}</p>
          </div>
        </div>
      </div>

      {/* FILTER & SEARCH BAR — incidents tab only */}
      {tab === "INCIDENTS" && (
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-4 rounded-2xl flex justify-between items-center shrink-0 shadow-md dark:shadow-lg transition-colors duration-500">
          <div className="flex gap-2">
              {["ALL", "CRITICAL", "WARNING", "RECOVERY"].map(f => (
                  <button key={f} onClick={() => setFilter(f)} className={`px-5 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 ${filter === f ? 'bg-cyan-700 dark:bg-white/10 text-white shadow-md dark:shadow-none' : 'text-slate-600 hover:text-slate-900 dark:hover:text-slate-300'}`}>
                      {f}
                  </button>
              ))}
          </div>
          <div className="relative">
              <Search className="h-4 w-4 absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-600 dark:text-slate-500 transition-colors duration-500" />
              <input type="text" placeholder="Search logs..." value={search} onChange={(e) => setSearch(e.target.value)} className="bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/5 text-sm text-slate-900 dark:text-white pl-10 pr-4 py-2 rounded-xl outline-none focus:border-cyan-400 dark:focus:border-cyan-500/50 w-64 transition-all duration-300" />
          </div>
      </div>
      )}

      {/* FORENSICS LIST */}
      {tab === "INCIDENTS" ? (
      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-4 custom-scrollbar">
            {loading ? (
                <div className="text-center text-slate-600 text-sm italic py-20 animate-pulse transition-colors duration-500">Scanning forensics database...</div>
            ) : filteredLogs.length === 0 ? (
                <div className="text-center text-slate-600 dark:text-slate-600 text-sm italic py-20 transition-colors duration-500">No incident logs found matching this criteria.</div>
            ) : filteredLogs.map((log, idx) => {
                const type = (log.type || "EVENT").toUpperCase();
                const status = (log.status || "").toUpperCase();

                const isCritical = type.includes("CRASH") || type.includes("HALTED") || type.includes("CRITICAL") || status.includes("CRITICAL");
                const isWarning = type.includes("WARNING") || status.includes("WARNING");
                const isRecovery = type.includes("SUCCESS") || status.includes("RECOVERY");

                return (
                <div key={idx} className={`p-5 rounded-2xl border transition-all duration-300 flex items-center justify-between group ${isCritical ? 'bg-red-50 dark:bg-red-950/10 border-red-200 dark:border-red-500/10 hover:border-red-300 dark:hover:border-red-500/30' : isWarning ? 'bg-orange-50 dark:bg-orange-950/10 border-orange-200 dark:border-orange-500/10 hover:border-orange-300 dark:hover:border-orange-500/30' : isRecovery ? 'bg-green-50 dark:bg-green-950/10 border-green-200 dark:border-green-500/10 hover:border-green-300 dark:hover:border-green-500/30' : 'bg-slate-50 dark:bg-white/[0.02] border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/10'}`}>
                    <div className="flex items-center gap-5">
                        <div className={`p-3 rounded-xl transition-colors duration-500 ${isCritical ? 'bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-500' : isWarning ? 'bg-orange-100 dark:bg-orange-500/10 text-orange-700 dark:text-orange-500' : isRecovery ? 'bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-500' : 'bg-slate-200 dark:bg-slate-500/10 text-slate-600 dark:text-slate-400'}`}>
                            {isCritical ? <ShieldAlert className="h-6 w-6" /> : isWarning ? <AlertTriangle className="h-6 w-6" /> : isRecovery ? <CheckCircle2 className="h-6 w-6" /> : <Terminal className="h-6 w-6" />}
                        </div>
                        <div>
                            <div className="flex items-center gap-3 mb-1">
                                <h4 className="text-slate-900 dark:text-white font-bold text-sm tracking-wide transition-colors duration-500">{log.message?.split('|')[0] || "Event"}</h4>
                                <Badge variant="outline" className="text-[9px] border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-black/50 transition-colors duration-500">{log.timestamp}</Badge>
                            </div>
                            <div className="flex items-center gap-3 text-[10px] font-black uppercase tracking-widest text-slate-600 transition-colors duration-500">
                                <span className="text-cyan-700 dark:text-cyan-400 transition-colors duration-500">@{log.node_id}</span>
                                <span className="text-slate-600 dark:text-slate-600">•</span>
                                <span className="text-slate-600 dark:text-slate-400 transition-colors duration-500">SRV: {log.service}</span>
                                <span className="text-slate-600 dark:text-slate-600">•</span>
                                <span className={`transition-colors duration-500 ${isCritical ? 'text-red-700 dark:text-red-400' : isWarning ? 'text-orange-700 dark:text-orange-400' : 'text-green-700 dark:text-green-400'}`}>{plainType(type)}</span>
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
      ) : tab === "DELIVERIES" ? (
      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-3 custom-scrollbar">
            {deliveries.length === 0 ? (
                <div className="text-center text-slate-600 dark:text-slate-600 text-sm italic py-20">No alert deliveries recorded yet.</div>
            ) : deliveries.map((d) => (
                <div key={d.id} className="p-4 rounded-2xl border bg-slate-50 dark:bg-white/[0.02] border-slate-200 dark:border-white/5 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                        <div className="flex items-center gap-3 mb-1 flex-wrap">
                            <span className="text-slate-900 dark:text-white font-bold text-sm">{d.hostname || "Unnamed node"}</span>
                            <Badge variant="outline" className="text-[9px] border-slate-200 dark:border-white/10 text-slate-600 bg-slate-100 dark:bg-black/50">{d.channel}{d.target ? ` → ${d.target}` : ""}</Badge>
                            <Badge className={`text-[9px] font-black uppercase ${d.status === 'sent' ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : d.status === 'dead_letter' ? 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400' : d.status === 'muted' ? 'bg-slate-200 dark:bg-slate-500/20 text-slate-600 dark:text-slate-400' : d.status === 'suppressed' ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400' : 'bg-orange-100 dark:bg-orange-500/20 text-orange-700 dark:text-orange-400'}`}>{d.status.replace(/_/g, ' ')}</Badge>
                            <span className="text-[10px] font-mono text-slate-600 dark:text-slate-400">{d.created_at}</span>
                        </div>
                        <p className="text-xs text-slate-600 truncate">{d.status_header || d.metric || ""}{d.error ? ` — ${d.error}` : d.provider_response ? ` — ${d.provider_response}` : ""}{d.suppressed_reason ? ` — ${d.suppressed_reason}` : ""}</p>
                        <p className="text-[10px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400 mt-1">Attempt {d.attempt}/{d.max_attempts}{d.next_retry_at ? ` · Next retry ${d.next_retry_at}` : ""}</p>
                    </div>
                </div>
            ))}
         </div>
      </div>
      ) : tab === "ESCALATIONS" ? (
      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-3 custom-scrollbar">
            <p className="text-xs text-slate-600 mb-2">Unacknowledged incidents are re-notified until they are acknowledged or resolved — at most {escCfg.max_repeats} reminders per incident. Acknowledging stops all further reminders immediately.</p>
            {escalations.filter(e => e.status === 'open').length === 0 ? (
                <div className="text-center text-slate-600 dark:text-slate-600 text-sm italic py-20">No open escalations. An unacknowledged incident will appear here with its next reminder time.</div>
            ) : escalations.filter(e => e.status === 'open').map((e) => (
                <div key={e.id} className="p-4 rounded-2xl border bg-amber-50 dark:bg-amber-950/10 border-amber-200 dark:border-amber-500/10 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                        <div className="flex items-center gap-3 mb-1 flex-wrap">
                            <span className="text-slate-900 dark:text-white font-bold text-sm">{e.hostname || "Unnamed node"}</span>
                            <Badge className="text-[9px] font-black uppercase bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400">{e.severity || "warning"}</Badge>
                            <Badge variant="outline" className="text-[9px] border-slate-200 dark:border-white/10 text-slate-600 bg-slate-100 dark:bg-black/50">{e.channel}</Badge>
                            <span className="text-[10px] font-mono text-slate-600 dark:text-slate-400">{e.fired_at}</span>
                        </div>
                        <p className="text-xs text-slate-600 truncate">{e.status_header || e.metric || ""}</p>
                        <p className="text-[10px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400 mt-1">Reminders sent {e.escalation_count}/{escCfg.max_repeats}{e.next_escalation_at ? ` · Next reminder ${e.next_escalation_at}` : " · Reminder limit reached — no more messages will be sent"}</p>
                    </div>
                    <div className="flex gap-2 shrink-0">
                        <Button onClick={() => acknowledgeEscalation(e.id)} variant="outline" className="text-[9px] font-black uppercase tracking-widest px-4 h-9">Acknowledge</Button>
                    </div>
                </div>
            ))}
         </div>
      </div>
      ) : (
      <div className="flex-1 bg-white dark:bg-[#0c0c0c] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col transition-colors duration-500">
         <div className="flex-1 overflow-y-auto p-6 space-y-3 custom-scrollbar">
            <p className="text-xs text-slate-600 mb-2">Deliveries that failed all {`3`} attempts. Retry sends one more attempt; discard keeps the record visible as discarded.</p>
            {deadLetter.length === 0 ? (
                <div className="text-center text-slate-600 dark:text-slate-600 text-sm italic py-20">Dead-letter queue is empty. Failed deliveries will appear here after their last retry.</div>
            ) : deadLetter.map((d) => (
                <div key={d.id} className="p-4 rounded-2xl border bg-red-50 dark:bg-red-950/10 border-red-200 dark:border-red-500/10 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                        <div className="flex items-center gap-3 mb-1 flex-wrap">
                            <span className="text-slate-900 dark:text-white font-bold text-sm">{d.hostname || "Unnamed node"}</span>
                            <Badge variant="outline" className="text-[9px] border-slate-200 dark:border-white/10 text-slate-600 bg-slate-100 dark:bg-black/50">{d.channel}{d.target ? ` → ${d.target}` : ""}</Badge>
                            <span className="text-[10px] font-mono text-slate-600 dark:text-slate-400">{d.created_at}</span>
                        </div>
                        <p className="text-xs text-slate-600 truncate">{d.status_header || d.metric || ""}{d.error ? ` — ${d.error}` : ""}</p>
                        <p className="text-[10px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400 mt-1">Failed after {d.attempt} attempts</p>
                    </div>
                    <div className="flex gap-2 shrink-0">
                        <Button onClick={() => retryDeadLetter(d.id)} variant="outline" className="text-[9px] font-black uppercase tracking-widest px-4 h-9">Retry</Button>
                        <Button onClick={() => discardDeadLetter(d.id)} variant="outline" className="text-[9px] font-black uppercase tracking-widest px-4 h-9 border-red-200 text-red-700 dark:text-red-600">Discard</Button>
                    </div>
                </div>
            ))}
         </div>
      </div>
      )}

      {/* 🟢 RCA / LOG VIEWER MODAL */}
      <Dialog open={!!selectedRCA} onOpenChange={() => setSelectedRCA(null)}>
        <DialogContent className="bg-white dark:bg-[#020617] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white max-w-4xl rounded-[2.5rem] p-0 overflow-hidden shadow-2xl dark:shadow-[0_0_50px_rgba(0,0,0,0.8)] transition-colors duration-500">
            <div className="p-6 border-b border-slate-200 dark:border-white/5 bg-slate-50 dark:bg-[#0B1120] flex justify-between items-start transition-colors duration-500">
                <div>
                    <DialogTitle className="text-xl font-black italic uppercase tracking-tighter flex items-center gap-3 text-cyan-700 dark:text-cyan-400 transition-colors duration-500">
                        <Terminal className="h-5 w-5" /> Root Cause Log Viewer
                    </DialogTitle>
                    <DialogDescription className="text-slate-600 text-[10px] font-black uppercase tracking-widest mt-1 transition-colors duration-500">
                        Detailed Event Trace for @{selectedRCA?.node_id}
                    </DialogDescription>
                </div>
                <Badge className={`border-none px-3 py-1 italic font-black text-[10px] transition-colors duration-500 ${selectedRCA?.type.includes("CRASH") ? 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400' : selectedRCA?.type.includes("SUCCESS") ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : 'bg-orange-100 dark:bg-orange-500/20 text-orange-700 dark:text-orange-400'}`}>
                    {selectedRCA?.type}
                </Badge>
            </div>

            <div className="p-8 space-y-4 bg-slate-100 dark:bg-black/60 transition-colors duration-500">
                <div className="flex justify-between items-center bg-white dark:bg-white/5 p-4 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500 shadow-sm dark:shadow-none">
                    <div>
                        <p className="text-[8px] font-black text-slate-600 uppercase transition-colors duration-500">Service Targeted</p>
                        <p className="text-sm font-mono text-cyan-700 dark:text-cyan-400 font-bold uppercase tracking-widest transition-colors duration-500">{selectedRCA?.service}</p>
                    </div>
                    <div className="text-right">
                        <p className="text-[8px] font-black text-slate-600 uppercase transition-colors duration-500">Timestamp</p>
                        <p className="text-sm font-mono text-slate-900 dark:text-white font-bold transition-colors duration-500">{selectedRCA?.timestamp}</p>
                    </div>
                </div>

                <div className="space-y-2">
                    <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Deep Execution Logs (Stdout/Stderr)</label>
                    <div className="bg-slate-50 dark:bg-[#0a0a0a] border border-slate-300 dark:border-slate-800 rounded-2xl p-6 font-mono text-xs text-slate-800 dark:text-slate-300 h-[300px] overflow-y-auto custom-scrollbar leading-relaxed whitespace-pre-wrap shadow-inner transition-colors duration-500">
                        {String(selectedRCA?.message || "").includes('|')
                            ? String(selectedRCA?.message).split('|').slice(1).join('|').trim()
                            : String(selectedRCA?.message || "No stacktrace recorded for this event.")}
                    </div>
                </div>
            </div>

            <div className="p-5 bg-slate-50 dark:bg-[#0B1120] border-t border-slate-200 dark:border-white/5 flex justify-end transition-colors duration-500">
                <Button onClick={() => setSelectedRCA(null)} className="bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 text-slate-900 dark:text-white font-black uppercase text-[10px] tracking-widest px-8 rounded-xl shadow-md transition-all duration-300">
                    Close Viewer
                </Button>
            </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
