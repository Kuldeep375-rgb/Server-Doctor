import { useState, useEffect } from "react";
import { ShieldCheck, History, Info, AlertCircle, CheckCircle2, Terminal, Zap, ExternalLink, Activity, Server, Plus, Play, PowerOff, RefreshCw, Search, Download, Bell } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { toast } from "sonner";
import axios from "axios";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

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
        axios.get(`${API_BASE}/api/v1/remediation/policies`),
        axios.get(`${API_BASE}/api/v1/remediation/incidents`),
        axios.get(`${API_BASE}/api/v1/settings/integrations`).catch(() => ({ data: [] }))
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

  useEffect(() => {
    fetchData();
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

          const res = await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, payload);
          if (res.data.status === "success") {
              toast.success(`Rule Applied Successfully to Fleet!`, { id: toastId });
              setIsRuleModalOpen(false);
              fetchData();
          } else {
              toast.error("Deployment failed.", { id: toastId });
          }
      } catch (error) {
          toast.error("Masterbrain API unreachable.", { id: toastId });
      } finally { setIsDeploying(false); }
  };

  const disableRule = async () => {
      if (!serviceName.trim()) return;
      setIsDeploying(true);
      const toastId = toast.loading(`Disabling rule for ${serviceName} globally...`);
      try {
          const payload = { node_ids: ["ALL"], service_name: serviceName.toLowerCase().trim(), max_retries: -1 };
          const res = await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, payload);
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

      const serviceRealName = selectedIncident.service || String(selectedIncident.message || "").split('|')[0]?.trim() || "Unknown";

      const rcaText = `===================================================
SERVER DOCTOR - ROOT CAUSE ANALYSIS (RCA) REPORT
===================================================
Time Detected  : ${selectedIncident.timestamp || "N/A"}
Node / Server  : @${selectedIncident.node_id || "Unknown"}
Incident Type  : ${selectedIncident.type || "UNKNOWN"}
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
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-8 rounded-[2rem] shadow-md dark:shadow-2xl relative overflow-hidden transition-colors duration-500">
        <div className="absolute top-0 right-0 p-10 opacity-[0.03] dark:opacity-5 transition-opacity duration-500"><Zap className="h-40 w-40 text-cyan-600 dark:text-cyan-400" /></div>
        <div className="flex items-center gap-6 relative z-10">
          <div className="p-4 bg-cyan-50 dark:bg-cyan-500/10 rounded-2xl border border-cyan-200 dark:border-cyan-500/20 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
            <ShieldCheck className="h-10 w-10" />
          </div>
          <div>
            <h1 className="text-4xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">Automated Remediation</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mt-1 italic flex items-center gap-2 transition-colors duration-500">
               <Activity className="h-3 w-3 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Self-Healing Infrastructure & Incident Audit
            </p>
          </div>
        </div>
        <div className="flex gap-4 relative z-10">
            <div className="bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/5 p-4 rounded-2xl text-center min-w-[120px] transition-colors duration-500 shadow-sm dark:shadow-none">
                <p className="text-[9px] font-black text-slate-500 uppercase transition-colors duration-500">Active Policies</p>
                <p className="text-2xl font-black text-cyan-600 dark:text-cyan-400 tracking-tighter transition-colors duration-500">{policies?.length || 0}</p>
            </div>
            <div className="bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/5 p-4 rounded-2xl text-center min-w-[120px] transition-colors duration-500 shadow-sm dark:shadow-none">
                <p className="text-[9px] font-black text-slate-500 uppercase transition-colors duration-500">Auto-Heals</p>
                <p className="text-2xl font-black text-green-600 dark:text-green-400 tracking-tighter transition-colors duration-500">{incidents?.length || 0}</p>
            </div>
        </div>
      </div>

      <div className="grid grid-cols-12 gap-6">
        <div className="col-span-12 lg:col-span-4 space-y-4">
            <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-widest px-2 flex items-center gap-2 transition-colors duration-500">
                <ShieldCheck className="h-3 w-3" /> Configured Rules
            </h3>

            {policies?.length === 0 && !loading && (
                 <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-5 rounded-3xl text-center text-slate-500 text-xs italic transition-colors duration-500 shadow-sm dark:shadow-none">No rules active. Fleet is unprotected.</div>
            )}

            {policies?.map((policy, idx) => (
                <div key={policy?.id || idx} onClick={() => openEditModal(policy)} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-5 rounded-3xl flex items-center justify-between hover:border-cyan-300 dark:hover:border-cyan-500/50 hover:bg-cyan-50 dark:hover:bg-cyan-500/5 cursor-pointer transition-all duration-300 group shadow-sm hover:shadow-md dark:shadow-lg">
                    <div className="flex items-center gap-4">
                        <div className="p-2.5 bg-cyan-50 dark:bg-cyan-500/10 rounded-xl text-cyan-600 dark:text-cyan-400 group-hover:bg-cyan-600 dark:group-hover:bg-cyan-500 group-hover:text-white dark:group-hover:text-black transition-all duration-300">
                            <Zap className="h-5 w-5" />
                        </div>
                        <div>
                            <p className="text-sm font-black text-slate-900 dark:text-white uppercase italic tracking-wide transition-colors duration-500">{policy?.service || "Unknown"}</p>
                            <p className="text-[9px] font-bold text-slate-500 uppercase transition-colors duration-500">Retries: {policy?.max_retries || 0}</p>
                        </div>
                    </div>
                    <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-500 border-none text-[8px] font-black italic transition-colors duration-500">ACTIVE</Badge>
                </div>
            ))}

            <Button onClick={openNewRuleModal} className="w-full h-12 bg-cyan-50 dark:bg-cyan-600/10 border border-cyan-200 dark:border-cyan-500/30 text-cyan-700 dark:text-cyan-400 text-[10px] font-black uppercase tracking-widest rounded-2xl hover:bg-cyan-600 dark:hover:bg-cyan-500 hover:text-white dark:hover:text-black transition-all duration-300 flex items-center gap-2 shadow-none">
                <Plus className="h-4 w-4" /> Add Global Fleet Policy
            </Button>
        </div>

        <div className="col-span-12 lg:col-span-8 space-y-4">
            <div className="flex justify-between items-center px-2">
                <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                    <History className="h-3 w-3" /> Live Incident RCA
                </h3>

                <div className="relative">
                    <Search className="h-3 w-3 absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-400 dark:text-slate-500 transition-colors duration-500" />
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
                    <span className="text-[10px] font-black text-slate-500 uppercase tracking-widest transition-colors duration-500">
                        {searchQuery ? `Search Results (${filteredIncidents.length})` : "Recent Fleet Events"}
                    </span>
                    <span className="text-[10px] font-black text-cyan-600 dark:text-cyan-400 uppercase tracking-widest animate-pulse transition-colors duration-500">● Live Stream</span>
                </div>

                <div className="divide-y divide-slate-100 dark:divide-white/5 max-h-[500px] overflow-y-auto custom-scrollbar transition-colors duration-500">
                    {loading ? (
                         <div className="p-20 text-center text-slate-500 dark:text-slate-600 italic text-sm animate-pulse transition-colors duration-500">Syncing with Masterbrain DB...</div>
                    ) : filteredIncidents?.length === 0 ? (
                        <div className="p-20 text-center text-slate-500 dark:text-slate-600 italic text-sm transition-colors duration-500">
                            {searchQuery ? "No logs matched your search." : "No crashes reported. Infrastructure is 100% healthy."}
                        </div>
                    ) : filteredIncidents?.map((inc, idx) => {
                        const safeType = String(inc?.type || "UNKNOWN");
                        const safeMessage = String(inc?.message || "Unknown Crash Event|No Logs");
                        const isSuccess = safeType.includes('SUCCESS');
                        const isHalted = safeType.includes('HALTED');
                        const mainMessage = safeMessage.split('|')[0] || "Unknown Crash Event";

                        return (
                        <div key={idx} className="p-6 hover:bg-slate-50 dark:hover:bg-white/[0.02] transition-colors duration-300 flex items-center justify-between group">
                            <div className="flex items-center gap-5">
                                <div className={`p-2 rounded-full transition-colors duration-500 ${isSuccess ? 'bg-green-100 dark:bg-green-500/10 text-green-600 dark:text-green-500' : isHalted ? 'bg-red-100 dark:bg-red-500/10 text-red-600 dark:text-red-500' : 'bg-amber-100 dark:bg-amber-500/10 text-amber-600 dark:text-amber-500'}`}>
                                    {isSuccess ? <CheckCircle2 className="h-5 w-5" /> : <AlertCircle className="h-5 w-5" />}
                                </div>
                                <div>
                                    <div className="flex items-center gap-3">
                                        <p className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-tight italic transition-colors duration-500">{mainMessage}</p>
                                        <Badge variant="outline" className="text-[8px] border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 transition-colors duration-500">{inc?.timestamp || "N/A"}</Badge>
                                    </div>
                                    <p className="text-[10px] text-slate-600 dark:text-slate-500 mt-1 font-bold flex items-center gap-2 transition-colors duration-500">
                                        <Server className="h-3 w-3" /> Node: <span className="text-purple-600 dark:text-purple-400 transition-colors duration-500">@{inc?.node_id || "System"}</span>
                                        <span className="text-slate-300 dark:text-slate-700 transition-colors duration-500">|</span>
                                        Type: <span className={`transition-colors duration-500 ${isHalted ? "text-red-600 dark:text-red-400" : "text-cyan-600 dark:text-cyan-400"}`}>{safeType}</span>
                                    </p>
                                </div>
                            </div>
                            <Button onClick={() => setSelectedIncident(inc)} variant="ghost" size="sm" className="opacity-0 group-hover:opacity-100 transition-all duration-300 text-[9px] font-black uppercase text-cyan-600 dark:text-cyan-400 gap-2 hover:bg-cyan-50 dark:hover:bg-cyan-500/10 hover:text-cyan-700 dark:hover:text-cyan-300">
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
                <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-2 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
                    <Zap className="h-5 w-5" /> {editMode ? `Update Rule: ${serviceName}` : "Deploy Global Policy"}
                </DialogTitle>
                <DialogDescription className="text-slate-500 dark:text-slate-400 text-xs transition-colors duration-500">
                    {editMode ? "Modify parameters for this service across your entire fleet." : "Apply an auto-heal watchdog to a specific service across all connected nodes."}
                </DialogDescription>
            </DialogHeader>

            <div className="space-y-6">
                <div className="space-y-2">
                    <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest transition-colors duration-500">Target Service Name</label>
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
                        <h4 className="text-[10px] font-black text-red-600 dark:text-red-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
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
                        <Button onClick={disableRule} disabled={isDeploying} className="w-1/3 h-12 bg-red-50 dark:bg-red-600/10 hover:bg-red-600 text-red-600 dark:text-red-500 hover:text-white font-black uppercase text-xs tracking-widest rounded-xl transition-all duration-300">
                            <PowerOff className="h-4 w-4 mr-2" /> Disable
                        </Button>
                    )}
                    <Button onClick={deployGlobalRule} disabled={isDeploying || !serviceName} className={`h-12 bg-cyan-600 hover:bg-cyan-500 text-white font-black uppercase text-xs tracking-widest rounded-xl shadow-md dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300 ${editMode ? 'w-2/3' : 'w-full'}`}>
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
                                <Terminal className="h-6 w-6 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Root Cause Analysis (RCA)
                            </DialogTitle>
                            <DialogDescription className="text-slate-500 text-[10px] font-black uppercase tracking-widest mt-1 transition-colors duration-500">
                                Incident Report for Node: @{selectedIncident?.node_id || "Unknown"}
                            </DialogDescription>
                        </div>
                        <Badge className="border-none px-4 py-1 italic font-black text-[10px] bg-cyan-100 dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 transition-colors duration-500">
                            {selectedIncident?.type || "UNKNOWN"}
                        </Badge>
                    </div>
                </DialogHeader>
            </div>

            <div className="p-8 space-y-6 bg-white dark:bg-black/40 transition-colors duration-500">
                <div className="grid grid-cols-3 gap-6">
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-500 uppercase mb-1 transition-colors duration-500">Time Detected</p>
                        <p className="text-sm font-mono text-slate-900 dark:text-white font-bold transition-colors duration-500">{selectedIncident?.timestamp || "N/A"}</p>
                    </div>
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-500 uppercase mb-1 transition-colors duration-500">Target Service</p>
                        <p className="text-sm font-mono text-cyan-600 dark:text-cyan-400 font-bold uppercase tracking-widest italic transition-colors duration-500">
                            {selectedIncident?.service || String(selectedIncident?.message || "").split('|')[0]?.trim() || "Service Daemon"}
                        </p>
                    </div>
                    <div className="bg-slate-50 dark:bg-white/5 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                        <p className="text-[8px] font-black text-slate-500 uppercase mb-1 transition-colors duration-500">System Action</p>
                        <p className={`text-sm font-mono font-bold uppercase tracking-tighter italic transition-colors duration-500 ${String(selectedIncident?.type || "").includes('HALTED') ? 'text-red-600 dark:text-red-400' : 'text-green-600 dark:text-green-400'}`}>
                            {String(selectedIncident?.type || "").includes('HALTED') ? 'Watchdog Halted' : 'Auto-Restart Triggered'}
                        </p>
                    </div>
                </div>

                <div className="space-y-3">
                    <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                        <Info className="h-3 w-3" /> Captured Error Logs (RCA Snapshot)
                    </label>
                    <div className="bg-slate-950 dark:bg-black border border-red-500/20 rounded-2xl p-6 font-mono text-xs text-red-400 h-[250px] overflow-y-auto custom-scrollbar leading-relaxed whitespace-pre-wrap transition-colors duration-500 shadow-inner">
                        {String(selectedIncident?.message || "").includes('|')
                            ? String(selectedIncident?.message).split('|').slice(1).join('|').trim()
                            : String(selectedIncident?.message || "No detailed crash stacktrace found.")}
                    </div>
                </div>
            </div>

            <div className="p-6 bg-slate-50 dark:bg-[#0B1120] border-t border-slate-200 dark:border-white/5 flex justify-between items-center transition-colors duration-500">
                <Button onClick={downloadRCA} variant="outline" className="border-cyan-200 dark:border-cyan-500/30 text-cyan-600 dark:text-cyan-400 hover:bg-cyan-50 dark:hover:bg-cyan-500/10 hover:text-cyan-700 dark:hover:text-cyan-300 font-black uppercase text-[10px] tracking-widest h-12 px-6 rounded-2xl gap-2 transition-all duration-300 bg-white dark:bg-transparent">
                    <Download className="h-4 w-4" /> Download Report
                </Button>
                <Button onClick={() => setSelectedIncident(null)} className="bg-slate-800 hover:bg-slate-700 text-white font-black uppercase text-[10px] tracking-widest h-12 px-10 rounded-2xl transition-all duration-300 shadow-md dark:shadow-none">
                    Close Investigation
                </Button>
            </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
