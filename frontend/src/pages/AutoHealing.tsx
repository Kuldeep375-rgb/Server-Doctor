import { useState, useEffect } from "react";
import { ShieldCheck, History, Info, AlertCircle, CheckCircle2, Terminal, Zap, ExternalLink, Server, Plus, Play, PowerOff, RefreshCw, Search, Download, Bell } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";


export default function AutoHealing() {
  const [policies, setPolicies] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const [searchQuery, setSearchQuery] = useState("");

  const [alertChannels, setAlertChannels] = useState<any[]>([]);
  const [selectedChannel, setSelectedChannel] = useState("NONE");

  // Modal States
  const [isRuleModalOpen, setIsRuleModalOpen] = useState(false);
  const [editMode, setEditMode] = useState(false);
  const [serviceName, setServiceName] = useState("");
  const [enableHeal, setEnableHeal] = useState(true);
  const [maxRetries, setMaxRetries] = useState(3);
  const [isDeploying, setIsDeploying] = useState(false);

  const fetchData = async () => {
    try {
      const [polRes, incRes, intRes] = await Promise.all([
        axios.get(`${API_BASE}/api/v1/remediation/policies`, { headers: authHeaders() }),
        axios.get(`${API_BASE}/api/v1/remediation/incidents`, { headers: authHeaders() }),
        axios.get(`${API_BASE}/api/v1/settings/integrations`, { headers: authHeaders() }).catch(() => ({ data: [] }))
      ]);
      setPolicies(Array.isArray(polRes.data) ? polRes.data : []);

      setIncidents(Array.isArray(incRes.data) ? [...incRes.data].reverse() : []);

      // Load active channels
      if (Array.isArray(intRes.data)) {
          const active = intRes.data.filter((c: any) => c.is_active);
          setAlertChannels(active);
          // Only set default if we are creating a NEW rule and nothing is selected
          if (active.length > 0 && selectedChannel === "NONE" && !editMode) {
              setSelectedChannel(active[0].channel.toUpperCase());
          }
      }
    } catch (error) {
      console.error("API Error fetching remediation data:", error);
    } finally {
      setLoading(false);
    }
  };

  // Watchdog v2 (Phase 5): flap halts, recent restart events, backoff.
  const [watchdogV2, setWatchdogV2] = useState<any>(null);

  const fetchWatchdogV2 = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/watchdog/v2/status`, { headers: authHeaders() });
      setWatchdogV2(res.data);
    } catch (error) { setWatchdogV2(null); }
  };

  const resumeHalt = async (nodeId: string, service: string) => {
    if (!confirm(`Resume auto-heal for ${service} on ${nodeId}? The halt ends now and the service is re-enabled.`)) return;
    try {
      const res = await axios.post(`${API_BASE}/api/v1/watchdog/v2/halts/${encodeURIComponent(nodeId)}/${encodeURIComponent(service)}/resume`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message); fetchWatchdogV2(); }
      else { toast.error(res.data?.message || "Could not resume auto-heal."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not resume auto-heal."); }
  };

  useEffect(() => {
    fetchData();
    fetchWatchdogV2();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, []);

  const openNewRuleModal = () => {
      setEditMode(false);
      setServiceName("");
      setEnableHeal(true);
      setMaxRetries(3);
      if (alertChannels.length > 0) {
          setSelectedChannel(alertChannels[0].channel.toUpperCase());
      } else {
          setSelectedChannel("NONE");
      }
      setIsRuleModalOpen(true);
  };

  const openEditModal = (policy: any) => {
      if (!policy) return;
      setEditMode(true);
      setServiceName(policy.service || "");
      setEnableHeal(true);
      setMaxRetries(policy.max_retries || 3);

      if (policy.channel) {
          setSelectedChannel(policy.channel.toUpperCase());
      } else if (alertChannels.length > 0) {
          setSelectedChannel(alertChannels[0].channel.toUpperCase());
      } else {
          setSelectedChannel("NONE");
      }

      setIsRuleModalOpen(true);
  };

  const deployGlobalRule = async () => {
      if (!serviceName.trim()) return toast.error("Please enter a service name (e.g., nginx)");
      setIsDeploying(true);
      const toastId = toast.loading(editMode ? `Updating policy for ${serviceName}...` : `Deploying policy for ${serviceName}...`);

      try {
          const payload = {
              node_ids: ["ALL"],
              service_name: serviceName.toLowerCase().trim(),
              max_retries: enableHeal ? maxRetries : -1,
              alert_channel: selectedChannel
          };

          const res = await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, payload, { headers: authHeaders() });
          if (res.data.status === "success") {
              toast.success(`Rule Applied Successfully to Fleet!`, { id: toastId });
              setIsRuleModalOpen(false);
              fetchData();
          } else {
              toast.error("Deployment failed.", { id: toastId });
          }
      } catch (error) {
          toast.error("Could not reach the Server Doctor backend.", { id: toastId });
      } finally { setIsDeploying(false); }
  };

  const disableRule = async () => {
      if (!serviceName.trim()) return;
      setIsDeploying(true);
      const toastId = toast.loading(`Disabling rule for ${serviceName} globally...`);
      try {
          const payload = { node_ids: ["ALL"], service_name: serviceName.toLowerCase().trim(), max_retries: -1 };
          const res = await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, payload, { headers: authHeaders() });
          if (res.data.status === "success") {
              toast.success(`Rule Disabled Globally!`, { id: toastId });
              setIsRuleModalOpen(false);
              fetchData();
          }
      } catch (error) { toast.error("API Error", { id: toastId }); }
      finally { setIsDeploying(false); }
  };

  const filteredIncidents = incidents.filter(inc => {
      const searchStr = searchQuery.toLowerCase();
      const nodeName = String(inc?.node_id || "").toLowerCase();
      const msg = String(inc?.message || "").toLowerCase();
      const type = String(inc?.type || "").toLowerCase();
      return nodeName.includes(searchStr) || msg.includes(searchStr) || type.includes(searchStr);
  });

  const downloadRCA = () => {
      if (!selectedIncident) return;

      const serviceRealName = selectedIncident.service || String(selectedIncident.message || "").split('|')[0]?.trim() || "—";

      const rcaText = `===================================================
SERVER DOCTOR - ROOT CAUSE ANALYSIS (RCA) REPORT
===================================================
Time Detected  : ${selectedIncident.timestamp || "N/A"}
Node / Server  : @${selectedIncident.node_id || "—"}
Incident Type  : ${selectedIncident.type || "EVENT"}
Target Service : ${serviceRealName}
System Action  : ${String(selectedIncident.type || "").includes('HALTED') ? 'Watchdog Halted - Manual Intervention Required' : 'Auto-Restart Triggered Successfully'}

--- CAPTURED ERROR LOGS (SNAPSHOT) ---
${String(selectedIncident.message || "").includes('|') ? String(selectedIncident.message).split('|').slice(1).join('|').trim() : String(selectedIncident.message || "No detailed crash stacktrace found.")}

Generated by Server Doctor Automated Remediation Engine.
===================================================`;

      const blob = new Blob([rcaText], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `RCA_Report_${selectedIncident.node_id || "Node"}_${new Date().getTime()}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success("RCA Report Downloaded!");
  };

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      {/* Slim header — big title removed; live counts kept */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <p className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">
          Automated Remediation
        </p>
        <div className="flex gap-3">
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 px-4 py-2 rounded-xl text-center transition-colors duration-500 shadow-sm dark:shadow-none">
                <p className="text-[9px] font-black text-slate-600 uppercase">Active Policies</p>
                <p className="text-lg font-black text-cyan-700 dark:text-cyan-400 tracking-tighter transition-colors duration-500">{policies?.length || 0}</p>
            </div>
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 px-4 py-2 rounded-xl text-center transition-colors duration-500 shadow-sm dark:shadow-none">
                <p className="text-[9px] font-black text-slate-600 uppercase">Auto-Heals</p>
                <p className="text-lg font-black text-green-700 dark:text-green-400 tracking-tighter transition-colors duration-500">{incidents?.length || 0}</p>
            </div>
        </div>
      </div>

      {/* Watchdog v2 — flap halts and guarded restarts (Phase 5) */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
        <p className="text-sm font-bold text-slate-900 dark:text-white">Watchdog v2 — flap protection</p>
        <p className="text-xs text-slate-600">
          {watchdogV2
            ? `A service that restarts ${watchdogV2.flap_threshold} times in ${Math.round((watchdogV2.flap_window_seconds || 600) / 60)} minutes is halted instead of restarted forever. Master-issued restarts wait ${(watchdogV2.backoff_seconds || [30, 60, 120, 300]).join(", ")} seconds between attempts, and are never issued when the disk is ${watchdogV2.disk_full_percent}% full or inside a maintenance window. A service that recovers and stays running for ${Math.round((watchdogV2.stable_period_seconds || 300) / 60)} minutes earns a fresh retry budget. A service stopped manually is never restarted by auto-heal.`
            : "Flap protection status is unavailable."}
        </p>
        {watchdogV2 && Array.isArray(watchdogV2.retry_budgets) && watchdogV2.retry_budgets.length > 0 && (
          <div className="space-y-1">
            <p className="text-[10px] font-black text-slate-600 uppercase tracking-widest">Retry budgets</p>
            {watchdogV2.retry_budgets.map((b: any) => (
              <p key={`${b.node_id}:${b.service}`} className="text-[11px] text-slate-600">{b.node_id} · {b.service} — {b.crashes_in_window} crash(es) in the flap window · {b.stable ? "stably recovered, fresh budget" : "budget partly spent"}</p>
            ))}
          </div>
        )}
        {watchdogV2 && Array.isArray(watchdogV2.halts) && watchdogV2.halts.length === 0 && (
          <p className="text-xs text-slate-600">No services are halted right now.</p>
        )}
        {(watchdogV2?.halts || []).map((h: any) => (
          <div key={`${h.node_id}:${h.service}`} className="flex items-center justify-between gap-3 p-4 bg-red-50 dark:bg-red-500/5 border border-red-200 dark:border-red-500/20 rounded-2xl flex-wrap">
            <div>
              <p className="text-xs font-bold text-red-700 dark:text-red-400">Halted: {h.service} on {h.node_id}</p>
              <p className="text-[11px] text-slate-600">{h.reason} Halted at {h.halted_at}; expires {h.expires_at} unless resumed.</p>
            </div>
            <Button onClick={() => resumeHalt(h.node_id, h.service)} className="bg-cyan-700 hover:bg-cyan-800 text-white text-[10px] font-black uppercase tracking-widest h-9 px-4 rounded-xl">Resume auto-heal</Button>
          </div>
        ))}
        {(watchdogV2?.recent_events || []).slice(0, 5).map((e: any, i: number) => (
          <p key={i} className="text-[11px] text-slate-600">{e.created_at} · {e.node_id} · {e.service} · {e.event}{e.detail ? ` — ${e.detail}` : ""}</p>
        ))}
      </div>

      <div className="grid grid-cols-12 gap-6">
        <div className="col-span-12 lg:col-span-4 space-y-4">
            <h3 className="text-[10px] font-black text-slate-600 uppercase tracking-widest px-2 flex items-center gap-2 transition-colors duration-500">
                <ShieldCheck className="h-3 w-3" /> Configured Rules
            </h3>

            {policies?.length === 0 && !loading && (
                 <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-5 rounded-3xl text-center text-slate-600 text-xs italic transition-colors duration-500 shadow-sm dark:shadow-none">No rules active. Fleet is unprotected.</div>
            )}

            {policies?.map((policy, idx) => (
                <div key={policy?.id || idx} onClick={() => openEditModal(policy)} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-5 rounded-3xl flex items-center justify-between hover:border-cyan-300 dark:hover:border-cyan-500/50 hover:bg-cyan-50 dark:hover:bg-cyan-700/5 cursor-pointer transition-all duration-300 group shadow-sm hover:shadow-md dark:shadow-lg">
                    <div className="flex items-center gap-4">
                        <div className="p-2.5 bg-cyan-50 dark:bg-cyan-500/10 rounded-xl text-cyan-700 dark:text-cyan-400 group-hover:bg-cyan-700 dark:group-hover:bg-cyan-500 group-hover:text-white dark:group-hover:text-black transition-all duration-300">
                            <Zap className="h-5 w-5" />
                        </div>
                        <div>
                            <p className="text-sm font-black text-slate-900 dark:text-white uppercase italic tracking-wide transition-colors duration-500">{policy?.service || "—"}</p>
                            <p className="text-[9px] font-bold text-slate-600 uppercase transition-colors duration-500">Retries: {policy?.max_retries || 0}</p>
                        </div>
                    </div>
                    <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-500 border-none text-[8px] font-black italic transition-colors duration-500">ACTIVE</Badge>
                </div>
            ))}

            <Button onClick={openNewRuleModal} className="w-full h-12 bg-cyan-50 dark:bg-cyan-600/10 border border-cyan-200 dark:border-cyan-500/30 text-cyan-700 dark:text-cyan-400 text-[10px] font-black uppercase tracking-widest rounded-2xl hover:bg-cyan-700 dark:hover:bg-cyan-700 hover:text-white dark:hover:text-black transition-all duration-300 flex items-center gap-2 shadow-none">
                <Plus className="h-4 w-4" /> Add Global Fleet Policy
            </Button>
        </div>

        <div className="col-span-12 lg:col-span-8 space-y-4">
            <div className="flex justify-between items-center px-2">
                <h3 className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                    <History className="h-3 w-3" /> Live Incident RCA
                </h3>

                <div className="relative">
                    <Search className="h-3 w-3 absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-600 dark:text-slate-500 transition-colors duration-500" />
                    <input
                        type="text"
                        placeholder="Search Node, Error..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 text-xs text-slate-900 dark:text-white pl-8 pr-4 py-1.5 rounded-lg outline-none focus:border-cyan-400 dark:focus:border-cyan-500/50 w-48 transition-all duration-300 shadow-sm dark:shadow-none"
                    />
                </div>
            </div>

            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] overflow-hidden shadow-md dark:shadow-none transition-colors duration-500">
                <div className="p-6 border-b border-slate-200 dark:border-white/5 flex justify-between items-center bg-slate-50 dark:bg-black/20 transition-colors duration-500">
                    <span className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">
                        {searchQuery ? `Search Results (${filteredIncidents.length})` : "Recent Fleet Events"}
                    </span>
                    <span className="text-[10px] font-black text-cyan-700 dark:text-cyan-400 uppercase tracking-widest animate-pulse transition-colors duration-500">● Live Stream</span>
                </div>

                <div className="divide-y divide-slate-100 dark:divide-white/5 max-h-[500px] overflow-y-auto custom-scrollbar transition-colors duration-500">
                    {loading ? (
                         <div className="p-20 text-center text-slate-600 dark:text-slate-600 italic text-sm animate-pulse transition-colors duration-500">Loading incident data...</div>
                    ) : filteredIncidents?.length === 0 ? (
                        <div className="p-20 text-center text-slate-600 dark:text-slate-600 italic text-sm transition-colors duration-500">
                            {searchQuery ? "No logs matched your search." : "No incidents recorded."}
                        </div>
                    ) : filteredIncidents?.map((inc, idx) => {
                        const safeType = String(inc?.type || "EVENT");
                        const safeMessage = String(inc?.message || "Crash event|No Logs");
                        const isSuccess = safeType.includes('SUCCESS');
                        const isHalted = safeType.includes('HALTED');
                        const mainMessage = safeMessage.split('|')[0] || "Crash event";

                        return (
                        <div key={idx} className="p-6 hover:bg-slate-50 dark:hover:bg-white/[0.02] transition-colors duration-300 flex items-center justify-between group">
                            <div className="flex items-center gap-5">
                                <div className={`p-2 rounded-full transition-colors duration-500 ${isSuccess ? 'bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-500' : isHalted ? 'bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-500' : 'bg-amber-100 dark:bg-amber-500/10 text-amber-700 dark:text-amber-500'}`}>
                                    {isSuccess ? <CheckCircle2 className="h-5 w-5" /> : <AlertCircle className="h-5 w-5" />}
                                </div>
                                <div>
                                    <div className="flex items-center gap-3">
                                        <p className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-tight italic transition-colors duration-500">{mainMessage}</p>
                                        <Badge variant="outline" className="text-[8px] border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 transition-colors duration-500">{inc?.timestamp || "N/A"}</Badge>
                                    </div>
                                    <p className="text-[10px] text-slate-600 dark:text-slate-500 mt-1 font-bold flex items-center gap-2 transition-colors duration-500">
                                        <Server className="h-3 w-3" /> Node: <span className="text-purple-700 dark:text-purple-400 transition-colors duration-500">@{inc?.node_id || "System"}</span>
                                        <span className="text-slate-600 dark:text-slate-700 transition-colors duration-500">|</span>
                                        Type: <span className={`transition-colors duration-500 ${isHalted ? "text-red-700 dark:text-red-400" : "text-cyan-700 dark:text-cyan-400"}`}>{safeType}</span>
                                    </p>
                                </div>
                            </div>
                            <Button onClick={() => setSelectedIncident(inc)} variant="ghost" size="sm" className="opacity-0 group-hover:opacity-100 transition-all duration-300 text-[9px] font-black uppercase text-cyan-700 dark:text-cyan-400 gap-2 hover:bg-cyan-50 dark:hover:bg-cyan-700/10 hover:text-cyan-700 dark:hover:text-cyan-300">
                                View RCA <ExternalLink className="h-3.5 w-3.5" />
                            </Button>
                        </div>
                    )})}
                </div>
            </div>
        </div>
      </div>

      <Dialog open={isRuleModalOpen} onOpenChange={setIsRuleModalOpen}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white max-w-lg rounded-3xl p-6 shadow-xl dark:shadow-2xl transition-colors duration-500">
            <DialogHeader className="mb-4">
                <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-2 text-cyan-700 dark:text-cyan-400 transition-colors duration-500">
                    <Zap className="h-5 w-5" /> {editMode ? `Update Rule: ${serviceName}` : "Deploy Global Policy"}
                </DialogTitle>
                <DialogDescription className="text-slate-600 dark:text-slate-400 text-xs transition-colors duration-500">
                    {editMode ? "Modify parameters for this service across your entire fleet." : "Apply an auto-heal watchdog to a specific service across all connected nodes."}
                </DialogDescription>
            </DialogHeader>

            <div className="space-y-6">
                <div className="space-y-2">
                    <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Target Service Name</label>
                    <input
                        type="text"
                        placeholder="e.g. nginx, mysql, apache2"
                        value={serviceName}
                        onChange={(e) => setServiceName(e.target.value)}
                        disabled={editMode}
                        className={`w-full bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-500 transition-colors duration-500 ${editMode ? 'opacity-50 cursor-not-allowed' : ''}`}
                    />
                </div>

                <div className="bg-red-50 dark:bg-red-950/10 p-5 rounded-2xl border border-red-200 dark:border-red-500/20 space-y-4 transition-colors duration-500">
                    <div className="flex justify-between items-center mb-1">
                        <h4 className="text-[10px] font-black text-red-700 dark:text-red-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                            <AlertCircle className="h-3 w-3" /> Auto-Healing (On Crash)
                        </h4>
                        <Switch checked={enableHeal} onCheckedChange={setEnableHeal} className="data-[state=checked]:bg-red-500 dark:data-[state=checked]:bg-red-500" />
                    </div>

                    {enableHeal && (
                        <div className="space-y-4 pt-2 border-t border-red-200 dark:border-red-500/10 mt-2 transition-colors duration-500">
                            <div className="space-y-2">
                                <label className="text-[9px] font-bold text-slate-600 dark:text-slate-400 uppercase transition-colors duration-500">Max Restart Retries</label>
                                <input
                                    type="number" min="1" max="10"
                                    value={maxRetries}
                                    onChange={(e) => setMaxRetries(parseInt(e.target.value) || 1)}
                                    className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-lg p-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-red-500 transition-colors duration-500"
                                />
                            </div>

                            <div className="space-y-2">
                                <label className="text-[9px] font-bold text-slate-600 dark:text-slate-400 uppercase flex items-center gap-1 transition-colors duration-500"><Bell className="h-3 w-3"/> Alert Routing</label>
                                <select
                                    value={selectedChannel}
                                    onChange={(e) => setSelectedChannel(e.target.value)}
                                    className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-lg p-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-red-500 transition-colors duration-500"
                                >
                                    <option value="NONE">Silently Recover (No Alert)</option>
                                    {alertChannels.map(c => (
                                        <option key={c.channel} value={c.channel.toUpperCase()}>{c.channel.toUpperCase()}</option>
                                    ))}
                                </select>
                            </div>
                        </div>
                    )}
                </div>

                <div className="flex gap-4">
                    {editMode && (
                        <Button onClick={disableRule} disabled={isDeploying} className="w-1/3 h-12 bg-red-50 dark:bg-red-600/10 hover:bg-red-600 text-red-700 dark:text-red-500 hover:text-white font-black uppercase text-xs tracking-widest rounded-xl transition-all duration-300">
                            <PowerOff className="h-4 w-4 mr-2" /> Disable
                        </Button>
                    )}
                    <Button onClick={deployGlobalRule} disabled={isDeploying || !serviceName} className={`h-12 bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs tracking-widest rounded-xl shadow-md dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300 ${editMode ? 'w-2/3' : 'w-full'}`}>
                        {isDeploying ? <RefreshCw className="h-4 w-4 animate-spin" /> : editMode ? <><RefreshCw className="h-4 w-4 mr-2" /> Update Rule</> : <><Play className="h-4 w-4 mr-2 fill-current" /> Deploy to ALL Nodes</>}
                    </Button>
                </div>
            </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!selectedIncident} onOpenChange={() => setSelectedIncident(null)}>
        <DialogContent className="bg-white dark:bg-[#020617] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white max-w-4xl rounded-[2.5rem] p-0 overflow-hidden shadow-2xl dark:shadow-[0_0_50px_rgba(0,0,0,0.5)] transition-colors duration-500">
            <div className="p-8 border-b border-slate-200 dark:border-white/5 bg-slate-50 dark:bg-[#0B1120] transition-colors duration-500">
                <DialogHeader>
                    <div className="flex justify-between items-start">
                        <div>
                            <DialogTitle className="text-2xl font-black italic uppercase tracking-tighter flex items-center gap-3 transition-colors duration-500">
                                <Terminal className="h-6 w-6 text-cyan-700 dark:text-cyan-400 transition-colors duration-500" /> Root Cause Analysis (RCA)
                            </DialogTitle>
                            <DialogDescription className="text-slate-600 text-[10px] font-black uppercase tracking-widest mt-1 transition-colors duration-500">
                                Incident Report for Node: @{selectedIncident?.node_id || "Unnamed node"}
                            </DialogDescription>
                        </div>
                        <Badge className="border-none px-4 py-1 italic font-black text-[10px] bg-cyan-100 dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 transition-colors duration-500">
                            {selectedIncident?.type || "EVENT"}
                        </Badge>
                    </div>
                </DialogHeader>
            </div>

            <div className="p-8 space-y-6 bg-white dark:bg-black/40 transition-colors duration-500">
                <div className="grid grid-cols-3 gap-6">
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-600 uppercase mb-1 transition-colors duration-500">Time Detected</p>
                        <p className="text-sm font-mono text-slate-900 dark:text-white font-bold transition-colors duration-500">{selectedIncident?.timestamp || "N/A"}</p>
                    </div>
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-600 uppercase mb-1 transition-colors duration-500">Target Service</p>
                        <p className="text-sm font-mono text-cyan-700 dark:text-cyan-400 font-bold uppercase tracking-widest italic transition-colors duration-500">
                            {selectedIncident?.service || String(selectedIncident?.message || "").split('|')[0]?.trim() || "Service Daemon"}
                        </p>
                    </div>
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-600 uppercase mb-1 transition-colors duration-500">System Action</p>
                        <p className={`text-sm font-mono font-bold uppercase tracking-tighter italic transition-colors duration-500 ${String(selectedIncident?.type || "").includes('HALTED') ? 'text-red-700 dark:text-red-400' : 'text-green-700 dark:text-green-400'}`}>
                            {String(selectedIncident?.type || "").includes('HALTED') ? 'Watchdog Halted' : 'Auto-Restart Triggered'}
                        </p>
                    </div>
                </div>

                <div className="space-y-3">
                    <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                        <Info className="h-3 w-3" /> Captured Error Logs (RCA Snapshot)
                    </label>
                    <div className="bg-white dark:bg-black border border-red-500/20 rounded-2xl p-6 font-mono text-xs text-red-700 dark:text-red-400 h-[250px] overflow-y-auto custom-scrollbar leading-relaxed whitespace-pre-wrap transition-colors duration-500 shadow-inner">
                        {String(selectedIncident?.message || "").includes('|')
                            ? String(selectedIncident?.message).split('|').slice(1).join('|').trim()
                            : String(selectedIncident?.message || "No detailed crash stacktrace found.")}
                    </div>
                </div>
            </div>

            <div className="p-6 bg-slate-50 dark:bg-[#0B1120] border-t border-slate-200 dark:border-white/5 flex justify-between items-center transition-colors duration-500">
                <Button onClick={downloadRCA} variant="outline" className="border-cyan-200 dark:border-cyan-500/30 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-50 dark:hover:bg-cyan-700/10 hover:text-cyan-700 dark:hover:text-cyan-300 font-black uppercase text-[10px] tracking-widest h-12 px-6 rounded-2xl gap-2 transition-all duration-300 bg-white dark:bg-transparent">
                    <Download className="h-4 w-4" /> Download Report
                </Button>
                <Button onClick={() => setSelectedIncident(null)} className="bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 text-slate-900 dark:text-white font-black uppercase text-[10px] tracking-widest h-12 px-10 rounded-2xl transition-all duration-300 shadow-md dark:shadow-none">
                    Close Investigation
                </Button>
            </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
