import { useEffect, useState } from "react";
import axios from "axios";
import { useNavigate } from "react-router-dom";
import { Server, Activity, AlertTriangle, Plus, Power, RotateCw, Cpu, Database, HardDrive, Trash2, LineChart, DownloadCloud, Clock } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";

const API_BASE = "http://192.168.56.20:8001";

export default function Servers() {
  const [nodes, setNodes] = useState([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [currentAction, setCurrentAction] = useState({ type: "", nodeId: "", hostname: "" });

  const [analyticsOpen, setAnalyticsOpen] = useState(false);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [nodeGraphData, setNodeGraphData] = useState([]);
  const [timeRange, setTimeRange] = useState('live');

  // Check current theme for chart tooltip styling
  const [isDark, setIsDark] = useState(false);

  useEffect(() => {
    const checkTheme = () => setIsDark(document.documentElement.classList.contains('dark'));
    checkTheme();
    const observer = new MutationObserver(checkTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  const fetchNodes = async () => {
    try {
      const response = await axios.get(`${API_BASE}/api/v1/nodes`);
      setNodes(response.data);
      setLoading(false);
    } catch (error) { console.error("Server Doctor Sync Offline!", error); }
  };

  useEffect(() => {
    fetchNodes();
    const interval = setInterval(fetchNodes, 3000);
    return () => clearInterval(interval);
  }, []);

  // 🟢 BIG TOOL FIX: Smart Graph Polling (Zero Flicker, 5s Sync)
  useEffect(() => {
    if (!analyticsOpen || !selectedNode) return;
    const fetchNodeStats = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes/${selectedNode.id}/stats?range=${timeRange}`);

        // State Diffing: Only update if data actually changed to prevent Recharts flickering!
        setNodeGraphData(prev => {
            if (JSON.stringify(prev) === JSON.stringify(res.data)) return prev;
            return res.data;
        });
      } catch (e) { console.error("Failed to fetch node stats"); }
    };

    fetchNodeStats();

    let interval: any;
    // Slower polling for live graph (5s aligns with Agent push rate) to save Frontend CPU
    if (timeRange === 'live') interval = setInterval(fetchNodeStats, 5000);

    return () => clearInterval(interval);
  }, [analyticsOpen, selectedNode, timeRange]);

  const triggerAction = (type: string, nodeId: string, hostname: string) => {
    setCurrentAction({ type, nodeId, hostname });
    setConfirmOpen(true);
  };

  const openAnalytics = (node: any) => {
    setSelectedNode(node);
    setTimeRange('live');
    setAnalyticsOpen(true);
  };

  const executeAction = async () => {
    setConfirmOpen(false);
    if (currentAction.type === 'DELETE') {
        const promise = axios.delete(`${API_BASE}/api/v1/nodes/${currentAction.nodeId}`);
        toast.promise(promise, {
            loading: `Decommissioning ${currentAction.hostname}...`,
            success: () => { fetchNodes(); return `Kill Signal sent. Agent will self-destruct.`; },
            error: `Failed to remove node.`
        });
        return;
    }

    // 🟢 BIG TOOL FIX: Standardizing Payload for Python Agent
    const actionPayload = currentAction.type === 'POWER OFF' ? 'poweroff' : currentAction.type.toLowerCase();

    const promise = axios.post(`${API_BASE}/api/v1/nodes/${currentAction.nodeId}/action`, { action: actionPayload });
    toast.promise(promise, {
        loading: `Transmitting ${currentAction.type} packet...`,
        success: () => { fetchNodes(); return `Node confirmed signal. Executing.`; },
        error: `Signal Interrupted. Agent offline.`
    });
  };
  const formatLastSync = (dateString: string) => {
      if (!dateString || dateString === "Never") return "Syncing...";
      try {
          const date = new Date(dateString);
          if (isNaN(date.getTime())) return "Syncing...";
          return date.toLocaleTimeString('en-IN');
      } catch (e) { return "Syncing..."; }
  };

  const downloadNodeReport = async () => {
    if (!selectedNode) return;
    const toastId = toast.loading(`Extracting logs for ${selectedNode.hostname}...`);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/report?range=${timeRange}&node_id=${selectedNode.id}`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `${selectedNode.hostname}_Isolated_Report_${timeRange.toUpperCase()}.csv`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      toast.success(`Isolated report ready!`, { id: toastId });
    } catch (error) { toast.error("Failed to extract node report.", { id: toastId }); }
  };

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-3xl shadow-md dark:shadow-2xl relative overflow-hidden transition-colors duration-500">
        <div className="flex items-center gap-5">
          <div className="p-3.5 bg-cyan-50 dark:bg-cyan-500/10 rounded-2xl border border-cyan-200 dark:border-cyan-500/20 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
            <Server className="h-8 w-8" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">Infrastructure Assets</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mt-1 italic transition-colors duration-500">Fleet Command & Control Center</p>
          </div>
        </div>
        <div className="flex gap-3">
            <Button onClick={() => navigate('/agent-setup')} className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl shadow-sm dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300">
               <Plus className="h-3.5 w-3.5 mr-2" /> Add Node
            </Button>
        </div>
      </div>

      <div className="space-y-4">
        {nodes.map((node: any) => (
          <div key={node.id} className={`bg-white dark:bg-[#0B1120] border rounded-2xl p-5 flex flex-col lg:flex-row items-center justify-between gap-6 transition-all duration-300 group relative overflow-hidden shadow-sm hover:shadow-md dark:shadow-none ${node.is_online ? 'border-slate-200 dark:border-white/5 hover:border-cyan-300 dark:hover:border-cyan-500/30' : 'border-red-200 dark:border-red-500/20 opacity-80'}`}>
              <div className="flex items-center gap-5 w-full lg:w-[25%]">
                  <div className={`p-3 rounded-xl border transition-colors duration-500 ${node.is_online ? 'bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-green-500/20 text-green-600 dark:text-green-400' : 'bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/20 text-red-600 dark:text-red-400'}`}>
                      <Server className="h-6 w-6" />
                  </div>
                  <div>
                      <div className="flex items-center gap-2">
                          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase italic transition-colors duration-500">{node.hostname}</h3>
                          <Badge className={`text-[7px] font-black uppercase transition-colors duration-500 ${node.is_online ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400'}`}>
                              {node.is_online ? 'ONLINE' : 'OFFLINE'}
                          </Badge>
                      </div>
                      <p className="text-[9px] text-slate-500 font-mono mt-1 transition-colors duration-500">{node.ip_address} • {node.os_type}</p>
                  </div>
              </div>

              {/* Offline hone par CPU/RAM zero dikhayenge taaki UI clear rahe */}
              <div className="w-full lg:w-[40%] flex gap-6 px-6 border-l border-slate-200 dark:border-white/5 transition-colors duration-500">
                  <MetricColumn icon={<Cpu className="h-3 w-3" />} label="CPU" value={`${node.is_online ? (node.cpu_usage || node.cpu || 0) : 0}%`} percent={node.is_online ? (node.cpu_usage || node.cpu || 0) : 0} color="bg-cyan-500" />
                  <MetricColumn icon={<Database className="h-3 w-3" />} label="RAM" value={`${node.is_online ? (node.ram_usage || node.ram || 0) : 0}%`} subValue={node.ram_total ? `${node.ram_used || 0}gb/${node.ram_total}gb` : null} percent={node.is_online ? (node.ram_usage || node.ram || 0) : 0} color="bg-purple-500" />
                  <MetricColumn icon={<HardDrive className="h-3 w-3" />} label="DISK" value={`${node.is_online ? (node.disk_usage || node.disk || 0) : 0}%`} subValue={node.disk_total ? `${node.disk_used || 0}gb/${node.disk_total}gb` : null} percent={node.is_online ? (node.disk_usage || node.disk || 0) : 0} color="bg-emerald-500" />
              </div>

              <div className="flex items-center gap-3 w-full lg:w-[35%] justify-end pl-6 border-l border-slate-200 dark:border-white/5 transition-colors duration-500">
                  <div className="text-right mr-4 hidden xl:block">
                      <p className="text-[8px] font-black text-slate-500 dark:text-slate-600 uppercase mb-1 transition-colors duration-500">
                        <Clock className="inline-block h-2.5 w-2.5 mr-0.5" />
                        UPTIME: <span className="text-slate-700 dark:text-slate-300 ml-1 transition-colors duration-500">{node.is_online ? (node.uptime || "Calc...") : "OFFLINE"}</span>
                      </p>
                      <p className="text-[8px] font-black text-slate-500 dark:text-slate-600 uppercase transition-colors duration-500">Last Sync</p>
                      <p className={`text-[10px] font-bold font-mono transition-colors duration-500 ${node.is_online ? 'text-cyan-600 dark:text-cyan-500' : 'text-red-600 dark:text-red-500'}`}>
                        {formatLastSync(node.last_heartbeat)}
                      </p>
                  </div>

                  {/* Action Buttons with Smart Locks */}
                  <Button onClick={() => openAnalytics(node)} variant="outline" className="h-10 text-[9px] font-black uppercase tracking-widest bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-purple-50 hover:border-purple-200 dark:hover:bg-purple-500/10 dark:hover:border-purple-500/30 hover:text-purple-600 dark:hover:text-purple-400 px-3 transition-all duration-300 shadow-sm dark:shadow-none">
                      <LineChart className="h-3.5 w-3.5" />
                  </Button>
                  <Button onClick={() => triggerAction('REBOOT', node.id, node.hostname)} disabled={!node.is_online} variant="outline" className={`h-10 text-[9px] font-black uppercase tracking-widest px-3 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${node.is_online ? 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-blue-50 hover:border-blue-200 dark:hover:bg-blue-500/10 dark:hover:border-blue-500/30 hover:text-blue-600 dark:hover:text-blue-400' : 'border-slate-100 dark:border-white/5 text-slate-400 dark:text-slate-700 cursor-not-allowed'}`}>
                      <RotateCw className="h-3.5 w-3.5" />
                  </Button>
                  <Button onClick={() => triggerAction('POWER OFF', node.id, node.hostname)} disabled={!node.is_online} variant="outline" className={`h-10 text-[9px] font-black uppercase tracking-widest px-3 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${node.is_online ? 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-orange-50 hover:border-orange-200 dark:hover:bg-orange-500/10 dark:hover:border-orange-500/30 hover:text-orange-600 dark:hover:text-orange-400' : 'border-slate-100 dark:border-white/5 text-slate-400 dark:text-slate-700 cursor-not-allowed'}`}>
                      <Power className="h-3.5 w-3.5" />
                  </Button>
                  <Button onClick={() => triggerAction('DELETE', node.id, node.hostname)} variant="destructive" className="h-10 text-[9px] font-black uppercase tracking-widest bg-red-50 dark:bg-red-600/10 text-red-600 dark:text-red-500 border border-red-200 dark:border-red-600/20 hover:bg-red-600 hover:text-white px-3 transition-all duration-300 shadow-sm dark:shadow-none">
                      <Trash2 className="h-3.5 w-3.5" />
                  </Button>
              </div>
          </div>
        ))}
      </div>

      <Dialog open={analyticsOpen} onOpenChange={setAnalyticsOpen}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-2xl max-w-4xl transition-colors duration-500">
          <DialogHeader className="flex flex-row justify-between items-center border-b border-slate-200 dark:border-white/5 pb-4 transition-colors duration-500">
            <div>
              <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-3 transition-colors duration-500">
                <Activity className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> {selectedNode?.hostname} Analytics
              </DialogTitle>
              <p className="text-[10px] text-slate-500 uppercase tracking-widest mt-1 transition-colors duration-500">Deep Dive Node Telemetry</p>
            </div>

            <div className="flex items-center gap-3 mr-6">
              <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                {[ { id: 'live', label: 'LIVE' }, { id: '24h', label: '24 HOURS' }, { id: '7d', label: '7 DAYS' }, { id: '30d', label: '1 MONTH' } ].map((tab) => (
                  <button key={tab.id} onClick={() => setTimeRange(tab.id)}
                    className={`px-4 py-1.5 rounded-lg text-[9px] font-black tracking-widest transition-all duration-300 ${
                      timeRange === tab.id ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 border border-slate-200 dark:border-cyan-500/30 shadow-sm dark:shadow-none' : 'text-slate-500 hover:text-slate-900 dark:hover:text-white border border-transparent'
                    }`}
                  > {tab.label} </button>
                ))}
              </div>

              <button onClick={downloadNodeReport} className="p-2 bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-cyan-50 dark:hover:bg-cyan-500/20 hover:border-cyan-200 dark:hover:border-cyan-500/30 transition-all duration-300 text-slate-500 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 shadow-sm dark:shadow-none">
                 <DownloadCloud className="h-4 w-4" />
              </button>
            </div>

          </DialogHeader>
          <div className="h-[300px] w-full mt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={nodeGraphData}>
                <defs>
                  <linearGradient id="cpuNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/><stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/></linearGradient>
                  <linearGradient id="ramNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#a855f7" stopOpacity={0.4}/><stop offset="95%" stopColor="#a855f7" stopOpacity={0}/></linearGradient>
                  <linearGradient id="diskNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#10b981" stopOpacity={0.4}/><stop offset="95%" stopColor="#10b981" stopOpacity={0}/></linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? "#ffffff05" : "#00000010"} vertical={false} />
                <XAxis dataKey="time" stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} />
                <YAxis stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} unit="%" />
                <Tooltip contentStyle={{ backgroundColor: isDark ? '#020617' : '#ffffff', border: isDark ? '1px solid #1e293b' : '1px solid #e2e8f0', borderRadius: '12px', color: isDark ? '#fff' : '#0f172a', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)' }} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: '11px', fontWeight: 'bold', color: isDark ? '#94a3b8' : '#475569' }} />
                <Area type="monotone" dataKey="cpu" name="CPU Usage" stroke="#06b6d4" strokeWidth={2} fill="url(#cpuNode)" />
                <Area type="monotone" dataKey="ram" name="RAM Usage" stroke="#a855f7" strokeWidth={2} fill="url(#ramNode)" />
                <Area type="monotone" dataKey="disk" name="Disk Usage" stroke="#10b981" strokeWidth={2} fill="url(#diskNode)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent className="bg-white dark:bg-slate-950 border border-red-200 dark:border-red-500/30 text-slate-900 dark:text-white shadow-xl dark:shadow-[0_0_50px_rgba(127,29,29,0.4)] transition-colors duration-500">
          <AlertDialogHeader>
            <AlertDialogTitle className="uppercase italic font-black flex items-center gap-2 text-red-600 dark:text-red-500 text-xl border-b border-red-100 dark:border-red-500/20 pb-4 transition-colors duration-500">
              <AlertTriangle className="h-6 w-6" /> Critical Action Override
            </AlertDialogTitle>
            <AlertDialogDescription className="text-slate-600 dark:text-slate-400 font-medium pt-2 leading-relaxed transition-colors duration-500">
              You are about to execute <span className="text-red-600 dark:text-red-400 font-bold underline transition-colors duration-500">{currentAction.type}</span> on <span className="text-cyan-600 dark:text-cyan-400 font-bold transition-colors duration-500">{currentAction.hostname}</span>.
              <br/><br/> Proceed with caution.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter className="mt-4">
            <AlertDialogCancel className="bg-slate-100 dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-500 hover:text-slate-900 dark:hover:text-white font-bold uppercase text-[10px] transition-colors duration-300">Abort</AlertDialogCancel>
            <AlertDialogAction onClick={executeAction} className="bg-red-600 hover:bg-red-500 text-white font-black uppercase text-[10px] transition-colors duration-300">Execute {currentAction.type}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function MetricColumn({ icon, label, value, subValue, percent, color }: any) {
    return (
        <div className="flex-1 space-y-2">
            <div className="flex justify-between items-start">
                <span className="flex items-center gap-1 text-[9px] font-black uppercase text-slate-500 tracking-widest mt-1 transition-colors duration-500">{icon} {label}</span>
                <div className="text-right flex flex-col">
                    <span className="text-slate-900 dark:text-white font-mono text-[11px] font-bold transition-colors duration-500">{value}</span>
                    {subValue && <span className="text-[8px] text-slate-400 font-medium lowercase tracking-tight -mt-0.5 transition-colors duration-500">{subValue}</span>}
                </div>
            </div>
            <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-900 rounded-full overflow-hidden border border-slate-200 dark:border-white/[0.02] transition-colors duration-500">
                <div className={`h-full ${color} rounded-full transition-all duration-1000`} style={{ width: `${percent}%` }}></div>
            </div>
        </div>
    )
}
