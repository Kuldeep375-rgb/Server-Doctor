import { useEffect, useState, useRef } from "react";
import axios from "axios";
import { Server, Zap, Play, Square, RotateCw, Cpu, Activity, Settings, Terminal, RefreshCw, Box, ShieldAlert, ShieldCheck, AlertTriangle, CheckCircle2, Bell, MessageSquare, PauseCircle, PlayCircle, Clock, Plus, Search } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { toast } from "sonner";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";

const API_BASE = "http://192.168.56.20:8001";

export default function Services() {
  const [nodes, setNodes] = useState<any[]>([]);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [services, setServices] = useState<any[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [logModal, setLogModal] = useState<any>(null);
  const [liveLogs, setLiveLogs] = useState<string>("Loading logs...");
  const [searchQuery, setSearchQuery] = useState("");

  // Remediation & Config States
  const [remediationSvc, setRemediationSvc] = useState<any>(null);
  const [globalNodes, setGlobalNodes] = useState<any[]>([]);
  const [targetServer, setTargetServer] = useState<string>("");
  const [enableHeal, setEnableHeal] = useState<boolean>(true);
  const [enableLoad, setEnableLoad] = useState<boolean>(true);
  const [maxRetries, setMaxRetries] = useState<number>(3);
  const [fallbackAction, setFallbackAction] = useState<string>("HALT_ALERT");
  const [isDeploying, setIsDeploying] = useState(false);
  const [cpuThreshold, setCpuThreshold] = useState<number>(80);
  const [activeChannels, setActiveChannels] = useState<string[]>([]);
  const [selectedChannel, setSelectedChannel] = useState<string>("");
  const [customMsg, setCustomMsg] = useState<string>("");

  const [maintenanceSvc, setMaintenanceSvc] = useState<any>(null);
  const [maintenanceHours, setMaintenanceHours] = useState<number>(1);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [currentAction, setCurrentAction] = useState({ type: "", service: "", sType: "" });

  // Custom Service Tracking
  const [customSvcName, setCustomSvcName] = useState("");

  useEffect(() => {
    const fetchNodes = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes`);
        setNodes(res.data);
        if (res.data.length > 0 && !selectedNode) setSelectedNode(res.data[0]);
      } catch (error) {}
    };

    const fetchIntegrations = async () => {
        try {
            const res = await axios.get(`${API_BASE}/api/v1/settings/integrations`);
            const active = res.data.filter((i:any) => i.is_active).map((i:any) => i.channel.toUpperCase());
            setActiveChannels(active);
        } catch (error) {}
    };

    fetchNodes();
    fetchIntegrations();
    const interval = setInterval(fetchNodes, 5000);
    return () => clearInterval(interval);
  }, []);

  const scanServices = async (node: any, silent: boolean = false) => {
    if (!node) return;
    if (node.is_online === false) {
        if (!silent) toast.error(`Cannot scan. ${node.hostname} is OFFLINE.`);
        setServices([]);
        return;
    }
    if (!silent) setIsScanning(true);
    let toastId;
    if (!silent) toastId = toast.loading(`Scanning Daemons on ${node.ip_address}...`);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/${node.id}/services`);
      setServices(res.data || []);
      if (!silent) toast.success(`Found ${res.data.length} actual services`, { id: toastId });
    } catch (e) {
      if (!silent) toast.error(`Agent unresponsive`, { id: toastId });
    } finally {
      if (!silent) setIsScanning(false);
    }
  };

  useEffect(() => {
      if (selectedNode) scanServices(selectedNode, true);
  }, [selectedNode?.id]);

  useEffect(() => {
    const fetchLogs = async () => {
      if (!logModal || !selectedNode) return;
      setLiveLogs("Fetching real-time logs from server...");
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes/${selectedNode.id}/services/${logModal.name}/logs?type=${logModal.type}`);
        setLiveLogs(res.data.logs || "No logs found.");
      } catch (error) { setLiveLogs("Error fetching logs."); }
    };
    if (logModal) fetchLogs();
  }, [logModal, selectedNode]);

  // 🟢 NEW: Track Custom Service Feature
  const trackCustomService = async () => {
      if(!customSvcName.trim()) return;
      if(!selectedNode?.is_online) return toast.error("Node is offline.");

      const toastId = toast.loading(`Registering ${customSvcName} to Watchdog...`);
      try {
          await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, {
              node_ids: [selectedNode.id],
              service_name: customSvcName.toLowerCase().trim(),
              max_retries: -1, // Just monitor, don't auto-restart yet
              cpu_alert_threshold: 0,
              alert_channel: "NONE"
          });
          toast.success(`${customSvcName} is now being tracked!`, {id: toastId});
          setCustomSvcName("");
          scanServices(selectedNode, true); // Refresh UI list immediately
      } catch(e) { toast.error("Failed to register service.", {id: toastId}); }
  };

  const openRemediationModal = async (svc: any) => {
      setRemediationSvc(svc);
      setTargetServer(selectedNode?.id || "");

      const isHealActive = svc.auto_start === true && svc.max_retries !== -1;
      setEnableHeal(isHealActive);
      setMaxRetries(isHealActive && svc.max_retries !== undefined ? svc.max_retries : 3);

      const isLoadActive = svc.cpu_alert_threshold > 0;
      setEnableLoad(isLoadActive);
      setCpuThreshold(isLoadActive ? svc.cpu_alert_threshold : 80);
      setCustomMsg(svc.custom_message || "");

      // 🟢 BIG TOOL FIX: Perfect Channel State Binding
      if (!isHealActive && !isLoadActive) {
          setFallbackAction("HALT_ALERT");
          if (activeChannels.length > 0) setSelectedChannel(activeChannels[0]);
      } else {
          if (svc.fallback === "NONE" || svc.channel === "NONE" || svc.alert_channel === "NONE") {
              setFallbackAction("HALT_SILENT");
              setSelectedChannel("NONE");
          } else {
              setFallbackAction("HALT_ALERT");
              const savedChannel = svc.alert_channel || svc.channel;
              setSelectedChannel(savedChannel ? savedChannel.toUpperCase() : (activeChannels.length > 0 ? activeChannels[0] : "TELEGRAM"));
          }
      }

      try {
          const res = await axios.get(`${API_BASE}/api/v1/services/global/${svc.name}`);
          setGlobalNodes(res.data.nodes || []);
      } catch (error) {
          setGlobalNodes([{id: selectedNode.id, hostname: selectedNode.hostname, ip: selectedNode.ip_address}]);
      }
  };

  const needsAlertChannel = (enableHeal && fallbackAction === "HALT_ALERT") || enableLoad;

  const deployRemediationRule = async () => {
      if(needsAlertChannel && !selectedChannel) return toast.error("Select an Alert Channel.");

      setIsDeploying(true);
      const toastId = toast.loading("Deploying Policy...");
      try {
          const payload = {
              node_ids: targetServer === 'ALL' ? globalNodes.map(n => n.id) : [targetServer],
              service_name: remediationSvc.name,
              max_retries: enableHeal ? maxRetries : -1,
              cpu_alert_threshold: enableLoad ? cpuThreshold : 0,
              alert_channel: needsAlertChannel ? selectedChannel : "NONE",
              custom_message: customMsg.trim() !== "" ? customMsg : ""
          };
          const res = await axios.post(`${API_BASE}/api/v1/watchdog/deploy-global`, payload);
          if (res.data.status === "success") {
              toast.success("Policy Deployed Successfully", { id: toastId });
              setRemediationSvc(null);
              scanServices(selectedNode, true);
          } else toast.error("Failed.", { id: toastId });
      } catch (error) { toast.error("API Error", { id: toastId }); }
      finally { setIsDeploying(false); }
  };

  const disableRemediationRule = async () => {
      const toastId = toast.loading(`Disabling protection...`);
      try {
          const res = await axios.post(`${API_BASE}/api/v1/watchdog/toggle`, {
              node_id: selectedNode.id,
              service_name: remediationSvc.name,
              auto_start: false
          }, { timeout: 5000 });

          if (res.data.status === "success") {
              toast.success("Disabled successfully", { id: toastId });
              setRemediationSvc(null);
              scanServices(selectedNode, true);
          } else {
              toast.error(res.data.message || "Failed to disable", { id: toastId });
          }
      } catch (error: any) { toast.error("Server Error or Timeout", { id: toastId }); }
  };

  const setMaintenanceMode = async (hours: number, explicitSvc: any = null) => {
      const targetSvc = explicitSvc || maintenanceSvc;
      if (!targetSvc) return;

      const toastId = toast.loading(hours > 0 ? `Muting alerts for ${hours} hours...` : `Resuming Watchdog...`);
      try {
          const res = await axios.post(`${API_BASE}/api/v1/watchdog/maintenance`, {
              node_id: selectedNode.id, service_name: targetSvc.name, hours: hours
          });
          if (res.data.status === "success") {
              toast.success(hours > 0 ? "Maintenance Mode Active" : "Watchdog Resumed", { id: toastId });
              setMaintenanceSvc(null);
              scanServices(selectedNode, true);
          } else { toast.error("Failed to set maintenance.", { id: toastId }); }
      } catch (error) { toast.error("API Error", { id: toastId }); }
  };

  const executeServiceAction = async () => {
    setConfirmOpen(false);
    const toastId = toast.loading(`Executing ${currentAction.type}...`);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/nodes/${selectedNode.id}/services/action`, {
          service_name: currentAction.service, action: currentAction.type.toLowerCase(), service_type: currentAction.sType
      });
      if (res.data.status === "success") {
          toast.success(`${currentAction.service} ${currentAction.type}ed`, { id: toastId });
          scanServices(selectedNode, true);
      }
    } catch (error) { toast.error("Action Failed", {id: toastId}); }
  };

  const confirmAction = (type: string, service: string, sType: string, svcObj: any) => {
    if (type === 'STOP' && svcObj?.auto_start && svcObj?.max_retries !== -1 && !svcObj?.in_maintenance) {
        return toast.error(`Auto-Healing Active on ${service}!`, { description: "Pause Watchdog (Maintenance) or Disable rule before manual stop." });
    }
    setCurrentAction({ type, service, sType });
    setConfirmOpen(true);
  };

  const filteredServices = services.filter(s => s.name.toLowerCase().includes(searchQuery.toLowerCase())).sort((a, b) => {
      const isARunning = a.status === 'running' || a.status === 'Up' || a.status === 'RUNNING' || a.status === 'active';
      const isBRunning = b.status === 'running' || b.status === 'Up' || b.status === 'RUNNING' || b.status === 'active';
      if (isARunning && !isBRunning) return -1;
      if (!isARunning && isBRunning) return 1;
      return a.name.localeCompare(b.name);
  });

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 transition-colors duration-500">
        <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tight flex items-center gap-3 uppercase italic transition-colors duration-500">
          <Zap className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Service Manager
        </h1>

        <div className="flex items-center gap-3 w-full md:w-auto">
            {/* Custom Service Adder */}
            <div className="flex items-center bg-white dark:bg-slate-900/50 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-1.5 shadow-sm dark:shadow-none transition-colors duration-500">
                <Plus className="h-4 w-4 text-cyan-600 dark:text-cyan-400 mr-2" />
                <input
                    value={customSvcName}
                    onChange={(e) => setCustomSvcName(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && trackCustomService()}
                    className="bg-transparent border-none text-xs text-slate-900 dark:text-white outline-none w-32 placeholder:text-slate-400"
                    placeholder="Track custom..."
                />
                <Button onClick={trackCustomService} size="sm" className="h-6 text-[9px] font-black uppercase bg-cyan-600 hover:bg-cyan-500 text-white ml-2 rounded">Add</Button>
            </div>

            <Button onClick={() => scanServices(selectedNode)} disabled={isScanning || !selectedNode} className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl shadow-md dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300">
               <RefreshCw className={`h-3.5 w-3.5 mr-2 ${isScanning ? 'animate-spin' : ''}`} /> {isScanning ? 'Scanning...' : 'Sync Daemons'}
            </Button>
        </div>
      </div>

      <div className="grid grid-cols-12 gap-6">
        <div className="col-span-12 lg:col-span-3 space-y-3 transition-colors duration-500">
            <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mb-2 px-2 transition-colors duration-500">Target Node</h3>
            {nodes.map((node) => (
                <button key={node.id} onClick={() => setSelectedNode(node)} className={`w-full text-left p-4 rounded-2xl border transition-all duration-300 flex items-center justify-between group shadow-sm dark:shadow-none ${selectedNode?.id === node.id ? 'bg-cyan-50 dark:bg-cyan-500/10 border-cyan-300 dark:border-cyan-500 text-slate-900 dark:text-white' : 'bg-white dark:bg-[#0B1120] border-slate-200 dark:border-white/5 text-slate-500 dark:text-slate-400 hover:border-slate-300 dark:hover:border-white/10'}`}>
                    <div className="flex items-center gap-3">
                        <Server className={`h-5 w-5 transition-colors duration-500 ${node.is_online ? 'text-cyan-600 dark:text-cyan-400' : 'text-red-600 dark:text-red-500'}`} />
                        <div className="flex flex-col">
                            <span className="text-sm font-black text-slate-900 dark:text-white tracking-wide flex items-center gap-2 transition-colors duration-500">{node.hostname} {!node.is_online && <Badge variant="outline" className="text-[8px] h-4 px-1 bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-500 border-red-200 dark:border-transparent transition-colors duration-500">OFFLINE</Badge>}</span>
                            <span className="text-[9px] font-mono text-slate-500 mt-0.5 transition-colors duration-500">{node.ip_address}</span>
                        </div>
                    </div>
                    {selectedNode?.id === node.id && node.is_online && <div className="h-2 w-2 bg-cyan-500 rounded-full animate-pulse transition-colors duration-500" />}
                </button>
            ))}
        </div>

        <div className="col-span-12 lg:col-span-9 space-y-4 transition-colors duration-500">
            <div className="relative mb-4">
               <Search className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400 dark:text-slate-500 transition-colors duration-500" />
               <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} className="w-full bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl pl-12 pr-4 py-4 text-sm font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-400 dark:focus:border-cyan-500/50 shadow-sm dark:shadow-none transition-colors duration-300" placeholder="Search any service..." />
            </div>

            {!selectedNode ? (
                <div className="h-full flex flex-col items-center justify-center py-20 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] shadow-sm dark:shadow-none transition-colors duration-500"><Activity className="h-12 w-12 text-slate-300 dark:text-slate-700 mb-4 transition-colors duration-500" /><p className="text-slate-500 font-bold uppercase tracking-widest text-sm transition-colors duration-500">Select a node</p></div>
            ) : filteredServices.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center py-20 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] text-center shadow-sm dark:shadow-none transition-colors duration-500">
                    <RefreshCw className={`h-12 w-12 text-cyan-500/20 mb-4 mx-auto transition-colors duration-500 ${isScanning ? 'animate-spin text-cyan-500' : ''}`} />
                    <p className="text-slate-500 font-bold uppercase tracking-widest text-sm transition-colors duration-500">{isScanning ? 'Fetching services...' : 'No services found. Use "Track Custom" to add one.'}</p>
                </div>
            ) : (
                filteredServices.map((svc: any, idx: number) => {
                    const isRunning = svc.status === 'running' || svc.status === 'Up' || svc.status === 'RUNNING' || svc.status === 'active';
                    return (
                        <div key={idx} className={`bg-white dark:bg-[#0B1120] border rounded-[2rem] p-6 flex flex-col md:flex-row items-center justify-between gap-6 transition-all duration-300 group shadow-sm hover:shadow-md dark:shadow-none ${svc.auto_start && isRunning && !svc.in_maintenance ? 'border-cyan-300 dark:border-cyan-500/30 dark:shadow-[0_0_15px_rgba(6,182,212,0.05)]' : !isRunning ? 'border-red-200 dark:border-red-500/20 opacity-80' : 'border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/20'}`}>

                            <div className="flex items-center gap-4 w-full md:w-[25%] transition-colors duration-500">
                                <div className={`p-3 rounded-2xl border transition-colors duration-500 ${isRunning ? 'bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-white/5 text-green-600 dark:text-green-400' : 'bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-white/5 text-red-600 dark:text-red-500'}`}>{svc.type === 'docker' ? <Box className="h-6 w-6" /> : <Settings className="h-6 w-6" />}</div>
                                <div>
                                    <div className="flex items-center gap-2">
                                        <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase italic tracking-wide transition-colors duration-500">{svc.name}</h3>
                                        {svc.auto_start && !svc.in_maintenance && <ShieldCheck className="h-3 w-3 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" />}
                                        {svc.in_maintenance && <Clock className="h-3 w-3 text-yellow-600 dark:text-yellow-500 transition-colors duration-500" />}
                                    </div>
                                    <Badge className={`text-[7px] mt-1 font-black uppercase transition-colors duration-500 ${isRunning ? 'bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-transparent' : 'bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-400 border-red-200 dark:border-transparent'}`}>{isRunning ? 'RUNNING' : 'STOPPED'}</Badge>
                                </div>
                            </div>

                            <div className="w-full md:w-[35%] px-4 md:border-l border-slate-200 dark:border-white/5 space-y-3 transition-colors duration-500">
                                <MetricRow icon={<Cpu className="h-3 w-3" />} label="SERVICE LOAD" value={`${isRunning ? svc.cpu : 0}%`} percent={isRunning ? svc.cpu : 0} color="bg-cyan-500" />
                                <MetricRow icon={<Activity className="h-3 w-3" />} label="CPU THRESHOLD" value={`${svc.cpu_alert_threshold > 0 ? svc.cpu_alert_threshold : 'OFF'}%`} percent={svc.cpu_alert_threshold || 0} color="bg-orange-500" />
                            </div>

                            <div className="flex items-center gap-3 w-full md:w-[40%] justify-end pl-4 md:border-l border-slate-200 dark:border-white/5 transition-colors duration-500">

                                {(svc.auto_start || svc.cpu_alert_threshold > 0) && (
                                    <Button variant="outline" size="icon" title={svc.in_maintenance ? "Resume Watchdog" : "Pause Watchdog (Maintenance)"} onClick={() => svc.in_maintenance ? setMaintenanceMode(0, svc) : setMaintenanceSvc(svc)} className={`h-10 w-10 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none ${svc.in_maintenance ? 'bg-yellow-50 dark:bg-yellow-500/20 text-yellow-600 dark:text-yellow-400 border-yellow-200 dark:border-yellow-500/50 hover:bg-yellow-100 dark:hover:bg-yellow-500/40' : 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 bg-white dark:bg-transparent hover:bg-yellow-50 dark:hover:bg-yellow-500/10 hover:text-yellow-600 dark:hover:text-yellow-400 hover:border-yellow-200'}`}>
                                        {svc.in_maintenance ? <PlayCircle className="h-4 w-4" /> : <PauseCircle className="h-4 w-4" />}
                                    </Button>
                                )}

                                <Button variant="outline" size="icon" onClick={() => openRemediationModal(svc)} title="Configure Policy" className={`h-10 w-10 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none ${svc.auto_start && !svc.in_maintenance ? 'bg-cyan-50 dark:bg-cyan-500/20 text-cyan-600 dark:text-cyan-400 border-cyan-200 dark:border-cyan-500/50' : 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 bg-white dark:bg-transparent hover:bg-cyan-50 dark:hover:bg-cyan-500/10 hover:text-cyan-600 dark:hover:text-cyan-400 hover:border-cyan-200'}`}><Settings className="h-4 w-4" /></Button>

                                <Button variant="ghost" size="icon" onClick={() => setLogModal(svc)} title="View Live Logs" className="h-10 w-10 text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 hover:bg-cyan-50 dark:hover:bg-cyan-500/10 rounded-xl transition-all duration-300 bg-white dark:bg-transparent border border-slate-200 dark:border-transparent shadow-sm dark:shadow-none">
                                    <Terminal className="h-4 w-4" />
                                </Button>

                                {isRunning && <Button variant="outline" size="icon" onClick={() => confirmAction('RESTART', svc.name, svc.type, svc)} className="h-10 w-10 border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 bg-white dark:bg-transparent hover:bg-blue-50 dark:hover:bg-blue-500/10 hover:text-blue-600 dark:hover:text-blue-400 rounded-xl transition-all duration-300 shadow-sm dark:shadow-none hover:border-blue-200"><RotateCw className="h-4 w-4" /></Button>}

                                {isRunning ? (
                                    <Button onClick={() => confirmAction('STOP', svc.name, svc.type, svc)} className="h-10 px-4 font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 bg-red-50 dark:bg-red-500/10 text-red-600 dark:text-red-400 border border-red-200 dark:border-transparent hover:bg-red-600 hover:border-red-600 hover:text-white shadow-sm dark:shadow-none"><Square className="h-3 w-3 mr-2 fill-current" /> Stop</Button>
                                ) : (
                                    <Button onClick={() => confirmAction('START', svc.name, svc.type, svc)} className="h-10 px-4 font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 bg-green-600 text-white hover:bg-green-500 shadow-sm dark:shadow-none"><Play className="h-3 w-3 mr-2 fill-current" /> Start</Button>
                                )}
                            </div>
                        </div>
                    );
                })
            )}
        </div>
      </div>

      <Dialog open={!!maintenanceSvc} onOpenChange={(o) => { if (!o) setMaintenanceSvc(null); }}>
          <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-yellow-500/30 text-slate-900 dark:text-white max-w-sm rounded-3xl shadow-xl dark:shadow-2xl transition-colors duration-500">
              <DialogHeader>
                  <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-2 transition-colors duration-500"><Clock className="h-5 w-5 text-yellow-600 dark:text-yellow-400" /> Maintenance Mode</DialogTitle>
                  <DialogDescription className="text-slate-500 dark:text-slate-400 text-xs transition-colors duration-500">Pause auto-healing and load alerts for <strong className="text-slate-700 dark:text-slate-300">{maintenanceSvc?.name}</strong> during updates.</DialogDescription>
              </DialogHeader>
              <div className="py-4 space-y-4">
                  <div className="space-y-2">
                      <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest transition-colors duration-500">Pause Duration (Hours)</label>
                      <select value={maintenanceHours} onChange={(e) => setMaintenanceHours(Number(e.target.value))} className="w-full bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm font-bold text-slate-900 dark:text-white outline-none focus:border-yellow-400 dark:focus:border-yellow-500 transition-colors duration-300">
                          <option value={1}>1 Hour</option>
                          <option value={2}>2 Hours</option>
                          <option value={6}>6 Hours</option>
                          <option value={12}>12 Hours</option>
                          <option value={24}>24 Hours</option>
                      </select>
                  </div>
              </div>
              <DialogFooter>
                  <Button onClick={() => setMaintenanceMode(maintenanceHours)} className="w-full bg-yellow-600 hover:bg-yellow-500 text-white font-black uppercase text-xs rounded-xl shadow-md dark:shadow-[0_0_15px_rgba(234,179,8,0.3)] transition-all duration-300">Mute Alerts</Button>
              </DialogFooter>
          </DialogContent>
      </Dialog>

      <Dialog open={!!remediationSvc} onOpenChange={(o) => { if (!o) setRemediationSvc(null); }}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border-t-4 border-t-cyan-500 border-x-slate-200 border-b-slate-200 dark:border-x-white/5 dark:border-b-white/5 text-slate-900 dark:text-white max-w-2xl p-0 rounded-3xl shadow-2xl max-h-[90vh] flex flex-col overflow-hidden transition-colors duration-500">
            <div className="p-6 md:p-8 overflow-y-auto custom-scrollbar flex-1">
                <DialogHeader className="mb-6">
                    <DialogTitle className="uppercase italic font-black text-2xl flex items-center gap-3 transition-colors duration-500">
                        <Settings className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> Configure Smart Policy
                    </DialogTitle>
                    <DialogDescription className="text-slate-500 dark:text-slate-400 text-xs font-medium transition-colors duration-500">
                        Set automated healing for crashes and receive alerts with logs when the service exceeds CPU limits.
                    </DialogDescription>
                </DialogHeader>

                <div className="grid grid-cols-2 gap-4 mb-6">
                    <div className="space-y-2">
                        <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-1 transition-colors duration-500">
                            <Server className="h-3 w-3" /> 1. Target Server
                        </label>
                        <select value={targetServer} onChange={(e) => setTargetServer(e.target.value)} className="w-full bg-slate-50 dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm font-bold text-slate-900 dark:text-white focus:outline-none focus:border-cyan-400 dark:focus:border-cyan-500 uppercase transition-all duration-300">
                            <option value={selectedNode?.id}>{selectedNode?.hostname} ({selectedNode?.ip_address})</option>
                            {globalNodes.filter(n => n.id !== selectedNode?.id).map(node => (
                                <option key={node.id} value={node.id}>{node.hostname} {node.ip ? `(${node.ip})` : ''}</option>
                            ))}
                            {globalNodes.length > 1 && (<option value="ALL" className="text-cyan-600 dark:text-cyan-400 font-black transition-colors duration-500">🚀 DEPLOY TO ALL NODES ({globalNodes.length})</option>)}
                        </select>
                    </div>
                    <div className="space-y-2">
                        <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-1 transition-colors duration-500">
                            <Box className="h-3 w-3" /> 2. Target Service
                        </label>
                        <div className="w-full bg-slate-100 dark:bg-black/50 border border-slate-200 dark:border-white/5 rounded-xl p-3 text-sm font-bold text-slate-500 dark:text-slate-400 flex items-center gap-2 cursor-not-allowed transition-colors duration-500 shadow-sm dark:shadow-none">
                            <div className="h-2 w-2 bg-green-500 rounded-full animate-pulse" /> {remediationSvc?.name || ""}
                        </div>
                    </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div className="bg-red-50 dark:bg-red-950/10 p-5 rounded-2xl border border-red-200 dark:border-red-500/20 space-y-4 transition-colors duration-500 shadow-sm dark:shadow-none">
                        <div className="flex justify-between items-center mb-1">
                            <h4 className="text-[10px] font-black text-red-600 dark:text-red-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                                <ShieldAlert className="h-3 w-3" /> Auto-Healing (On Crash)
                            </h4>
                            <Switch checked={enableHeal} onCheckedChange={setEnableHeal} className="data-[state=checked]:bg-red-500 dark:data-[state=checked]:bg-red-500" />
                        </div>
                        <div className={`space-y-3 transition-opacity duration-300 ${!enableHeal ? "opacity-40 dark:opacity-30 pointer-events-none grayscale" : ""}`}>
                            <div className="flex items-center gap-3 bg-white dark:bg-black/40 p-3 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500 shadow-sm dark:shadow-none">
                                <CheckCircle2 className="h-4 w-4 text-green-600 dark:text-green-500 transition-colors duration-500" />
                                <span className="text-xs font-bold text-slate-700 dark:text-slate-300 transition-colors duration-500">Attempt Service Restart</span>
                            </div>
                            <div className="grid grid-cols-2 gap-4">
                                <div className="space-y-1">
                                    <label className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase transition-colors duration-500">Max Retries</label>
                                    <input type="number" min="1" max="10" value={maxRetries} onChange={(e) => setMaxRetries(parseInt(e.target.value))} className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-lg p-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-red-400 dark:focus:border-red-500 transition-colors duration-300 shadow-sm dark:shadow-none" />
                                </div>
                                <div className="space-y-1">
                                    <label className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase transition-colors duration-500">Fallback Action</label>
                                    <select value={fallbackAction} onChange={(e) => setFallbackAction(e.target.value)} className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-lg p-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-red-400 dark:focus:border-red-500 transition-colors duration-300 shadow-sm dark:shadow-none">
                                        <option value="HALT_ALERT">HALT & ALERT</option>
                                        <option value="HALT_SILENT">HALT (SILENT)</option>
                                    </select>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div className="bg-orange-50 dark:bg-orange-950/10 p-5 rounded-2xl border border-orange-200 dark:border-orange-500/20 space-y-4 transition-colors duration-500 shadow-sm dark:shadow-none">
                        <div className="flex justify-between items-center mb-1">
                            <h4 className="text-[10px] font-black text-orange-600 dark:text-orange-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                                <Activity className="h-3 w-3" /> Load Monitor (No Restart)
                            </h4>
                            <Switch checked={enableLoad} onCheckedChange={setEnableLoad} className="data-[state=checked]:bg-orange-500 dark:data-[state=checked]:bg-orange-500" />
                        </div>
                        <div className={`space-y-4 pt-1 transition-opacity duration-300 ${!enableLoad ? "opacity-40 dark:opacity-30 pointer-events-none grayscale" : ""}`}>
                            <div className="space-y-2">
                                <div className="flex justify-between items-center">
                                    <label className="text-[10px] font-bold text-slate-500 dark:text-slate-400 uppercase transition-colors duration-500">Alert if CPU &gt; {cpuThreshold}%</label>
                                    <Badge className="bg-orange-100 dark:bg-orange-500/20 text-orange-600 dark:text-orange-300 text-[8px] border-none transition-colors duration-500">WARNING</Badge>
                                </div>
                                <input type="range" min="10" max="100" value={cpuThreshold} onChange={(e) => setCpuThreshold(parseInt(e.target.value))} className="w-full h-1.5 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-orange-500 dark:accent-orange-500 transition-colors duration-500" />
                            </div>
                            <div className="p-3 bg-white dark:bg-black/40 border border-slate-200 dark:border-white/5 rounded-xl text-[9px] text-slate-500 dark:text-slate-400 leading-relaxed font-bold transition-colors duration-500 shadow-sm dark:shadow-none">
                                If load exceeds this limit, system will <span className="text-slate-900 dark:text-white transition-colors duration-500">NOT restart</span> the service. It will only send a warning alert with logs.
                            </div>
                        </div>
                    </div>
                </div>

                {needsAlertChannel && (
                    <div className={`mt-6 bg-blue-50 dark:bg-blue-950/10 p-5 rounded-2xl border border-blue-200 dark:border-blue-500/20 space-y-4 transition-opacity duration-300 shadow-sm dark:shadow-none ${!enableHeal && !enableLoad ? 'opacity-40 dark:opacity-30 pointer-events-none grayscale' : ''}`}>
                        <h4 className="text-[10px] font-black text-blue-600 dark:text-blue-400 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                            <Bell className="h-3 w-3" /> Alert Routing & Payload
                        </h4>
                        <div className="space-y-4">
                            <div className="space-y-2">
                                <label className="text-[10px] font-bold text-slate-500 dark:text-slate-400 uppercase transition-colors duration-500">Delivery Channel</label>
                                <select value={selectedChannel} onChange={(e) => setSelectedChannel(e.target.value)} className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm font-bold text-slate-900 dark:text-white focus:outline-none focus:border-blue-400 dark:focus:border-blue-500 transition-colors duration-300 shadow-sm dark:shadow-none">
                                    {activeChannels.length === 0 ? (<option value="">-- No Active Channels (Setup in Settings First) --</option>) : (activeChannels.map(ch => <option key={ch} value={ch}>{ch}</option>))}
                                </select>
                            </div>
                            <div className="space-y-2">
                                <div className="flex justify-between items-center">
                                    <label className="text-[10px] font-bold text-slate-500 dark:text-slate-400 uppercase flex items-center gap-2 transition-colors duration-500">
                                        <MessageSquare className="h-3 w-3" /> Custom Alert Message (Optional)
                                    </label>
                                    <span className="text-[9px] text-blue-600 dark:text-blue-400 font-bold bg-blue-100 dark:bg-blue-500/10 px-2 py-0.5 rounded transition-colors duration-500">+ Logs will auto-attach</span>
                                </div>
                                <textarea value={customMsg} onChange={(e) => setCustomMsg(e.target.value)} placeholder={`e.g. Hey Admin, ${remediationSvc?.name || 'service'} on ${selectedNode?.hostname} needs attention. Please review logs.`} className="w-full bg-white dark:bg-black/50 border border-slate-200 dark:border-white/10 rounded-xl p-3 text-xs text-slate-700 dark:text-slate-300 focus:outline-none focus:border-blue-400 dark:focus:border-blue-500 min-h-[60px] custom-scrollbar transition-colors duration-300 shadow-inner" />
                            </div>
                        </div>
                    </div>
                )}
            </div>

            <div className="bg-slate-50 dark:bg-[#0B1120] p-5 md:p-6 flex gap-4 border-t border-slate-200 dark:border-white/10 shrink-0 mt-auto shadow-[0_-10px_30px_rgba(0,0,0,0.05)] dark:shadow-[0_-10px_30px_rgba(0,0,0,0.5)] transition-colors duration-500">
                {(remediationSvc?.auto_start || remediationSvc?.cpu_alert_threshold > 0) && (
                    <Button variant="destructive" className="w-1/3 h-12 font-black uppercase tracking-widest text-xs rounded-xl border border-red-200 dark:border-red-500/50 bg-red-50 dark:bg-red-950 text-red-600 dark:text-red-500 hover:bg-red-100 dark:hover:bg-red-900 transition-colors duration-300 shadow-sm dark:shadow-none" onClick={disableRemediationRule}>
                        Disable Rule
                    </Button>
                )}
                <Button onClick={deployRemediationRule} disabled={isDeploying || (!enableHeal && !enableLoad) || (needsAlertChannel && !selectedChannel)} className={`h-12 font-black uppercase tracking-widest text-xs rounded-xl shadow-md dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300 text-white ${(remediationSvc?.auto_start || remediationSvc?.cpu_alert_threshold > 0) ? 'w-2/3 bg-cyan-600 hover:bg-cyan-500' : 'w-full bg-blue-600 hover:bg-blue-500'}`}>
                    {isDeploying ? <RefreshCw className="h-4 w-4 animate-spin mr-2" /> : <Play className="h-4 w-4 mr-2 fill-current" />}
                    {(remediationSvc?.auto_start || remediationSvc?.cpu_alert_threshold > 0) ? 'Update Rule' : 'Deploy Rule'}
                </Button>
            </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!logModal} onOpenChange={() => { setLogModal(null); setLiveLogs("Loading logs..."); }}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white max-w-4xl shadow-2xl transition-colors duration-500">
            <DialogHeader>
                <DialogTitle className="uppercase italic font-black flex items-center gap-2 transition-colors duration-500"><Terminal className="h-5 w-5 text-cyan-600 dark:text-cyan-400" /> System Logs: {logModal?.name}</DialogTitle>
                <DialogDescription className="text-slate-500 dark:text-slate-400 text-xs font-mono transition-colors duration-500">{logModal?.type === 'docker' ? `docker logs ${logModal?.name}` : `journalctl -u ${logModal?.name}`} (Last 50 Lines)</DialogDescription>
            </DialogHeader>
            <div className="bg-slate-50 dark:bg-black rounded-xl p-4 font-mono text-xs text-slate-800 dark:text-slate-300 h-[400px] overflow-y-auto custom-scrollbar border border-slate-300 dark:border-white/10 space-y-1 shadow-inner transition-colors duration-500">
                <pre className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-green-700 dark:text-green-400 transition-colors duration-500">{liveLogs}</pre>
                <div className="animate-pulse text-cyan-600 dark:text-cyan-400 mt-2 transition-colors duration-500">_ Cursor active...</div>
            </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent className="bg-white dark:bg-slate-950 border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-xl dark:shadow-2xl transition-colors duration-500">
          <AlertDialogHeader>
            <AlertDialogTitle className="uppercase italic font-black transition-colors duration-500">Confirm {currentAction.type}?</AlertDialogTitle>
            <AlertDialogDescription className="text-slate-600 dark:text-slate-400 font-bold transition-colors duration-500">Are you sure you want to {currentAction.type.toLowerCase()} service <span className="text-cyan-600 dark:text-cyan-400 transition-colors duration-500">{currentAction.service}</span>?</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="bg-slate-100 dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-500 hover:text-slate-900 dark:hover:text-white transition-colors duration-300">Abort</AlertDialogCancel>
            <AlertDialogAction onClick={executeServiceAction} className="bg-red-600 hover:bg-red-500 text-white transition-colors duration-300">Confirm</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function MetricRow({ icon, label, value, percent, color }: any) {
    return (
        <div>
            <div className="flex justify-between text-[9px] font-black uppercase text-slate-500 dark:text-slate-400 mb-1 tracking-widest transition-colors duration-500">
                <span className="flex items-center gap-1 transition-colors duration-500">{icon} {label}</span>
                <span className="text-slate-900 dark:text-white font-mono transition-colors duration-500">{value}</span>
            </div>
            <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-900 rounded-full overflow-hidden border border-slate-200 dark:border-white/[0.02] transition-colors duration-500">
                <div className={`h-full ${color} rounded-full transition-all duration-1000`} style={{ width: `${percent}%` }}></div>
            </div>
        </div>
    )
}


