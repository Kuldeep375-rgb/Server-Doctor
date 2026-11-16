import { useEffect, useState } from "react";
import axios from "axios";
import { Zap, ShieldCheck, Clock, Activity, Settings, RotateCw, Server, Terminal } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

export default function Healing() {
  const [nodes, setNodes] = useState<any[]>([]);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [services, setServices] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  // 1. Fetch Real Nodes on Load
  useEffect(() => {
    const fetchNodes = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes`);
        setNodes(res.data);
        if (res.data.length > 0 && !selectedNode) {
          handleNodeChange(res.data[0]);
        }
      } catch (error) {
        toast.error("Failed to fetch infrastructure nodes");
      }
    };
    fetchNodes();
  }, []);

  // 2. Fetch Real Services when Node is clicked
  const handleNodeChange = async (node: any) => {
    setSelectedNode(node);
    setLoading(true);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/${node.id}/services`);
      // Map API data to match the UI structure. Default armed to false for now.
      const mappedServices = res.data.map((svc: any, index: number) => ({
        id: index,
        name: svc.name,
        status: svc.status.toUpperCase() === 'RUNNING' ? 'HEALTHY' : 'WARNING',
        fixes: 0, // Will be updated in Step 3
        lastFix: "Never", // Will be updated in Step 3
        armed: svc.auto_start || false // Pulling from Watchdog policy if it exists
      }));
      setServices(mappedServices);
      toast.info(`Engine listening to: ${node.hostname}`);
    } catch (e) {
      setServices([]);
      toast.error(`Could not fetch services for ${node.hostname}`);
    } finally {
      setLoading(false);
    }
  };

  const toggleArmed = (id: number, name: string) => {
    setServices((prev: any) => prev.map((svc: any) => {
      if (svc.id === id) {
        const newState = !svc.armed;
        toast.message(`${name} Protection: ${newState ? 'ARMED 🛡️' : 'DISARMED ⚠️'}`);
        // NOTE: In Step 2, we will call the API here to save this state in the DB
        return { ...svc, armed: newState };
      }
      return svc;
    }));
  };

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      {/* HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-3xl shadow-md dark:shadow-xl transition-colors duration-500">
        <div>
          <h1 className="text-3xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter flex items-center gap-3 transition-colors duration-500">
            <Zap className="h-8 w-8 text-cyan-600 dark:text-cyan-400 fill-cyan-100 dark:fill-cyan-400/20 transition-colors duration-500" /> Automated Remediation
          </h1>
          <p className="text-[10px] font-black text-slate-500 uppercase tracking-widest mt-1 transition-colors duration-500">Autonomous Recovery Engine & Failure Mitigation</p>
        </div>
        <Badge className="bg-cyan-100 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-200 dark:border-cyan-500/20 font-black px-4 py-1.5 italic animate-pulse transition-colors duration-500">
            AI ENGINE LISTENING
        </Badge>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <StatCard title="Total Recoveries" value="16" sub="This Week" icon={<ShieldCheck className="text-green-600 dark:text-green-400" />} />
        <StatCard title="Uptime Saved" value="4h 20m" sub="Estimated" icon={<Clock className="text-blue-600 dark:text-blue-400" />} />
        <StatCard title="Active Watchdogs" value="8" sub="Running Services" icon={<Activity className="text-purple-600 dark:text-purple-400" />} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* NODE SELECTION (Now Live) */}
        <div className="lg:col-span-1 space-y-3">
           <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mb-4 italic px-2 transition-colors duration-500">Target Infrastructure</h3>
           {nodes.length === 0 ? (
               <div className="p-4 text-xs text-slate-500 italic text-center transition-colors duration-500">No nodes found.</div>
           ) : (
               nodes.map((node) => (
                 <button
                   key={node.id}
                   onClick={() => handleNodeChange(node)}
                   className={`w-full text-left p-4 rounded-2xl border transition-all duration-300 flex items-center justify-between group ${selectedNode?.id === node.id ? 'bg-cyan-50 dark:bg-cyan-500/10 border-cyan-300 dark:border-cyan-500 text-slate-900 dark:text-white shadow-sm dark:shadow-[0_0_20px_rgba(6,182,212,0.15)]' : 'bg-white dark:bg-[#0B1120] border-slate-200 dark:border-white/5 text-slate-500 hover:border-slate-300 dark:hover:border-white/10'}`}
                 >
                    <div className="flex items-center gap-3">
                      <Server className={`h-4 w-4 transition-colors duration-300 ${selectedNode?.id === node.id ? 'text-cyan-600 dark:text-cyan-400' : 'text-slate-400 dark:text-slate-700'}`} />
                      <div className="flex flex-col">
                          <span className="text-xs font-black uppercase transition-colors duration-300">{node.hostname}</span>
                          <span className="text-[9px] font-mono text-cyan-600/70 dark:text-cyan-500/50 mt-0.5 transition-colors duration-300">{node.ip_address}</span>
                      </div>
                    </div>
                    {selectedNode?.id === node.id && <Activity className="h-3 w-3 text-cyan-600 dark:text-cyan-400 animate-pulse transition-colors duration-300" />}
                 </button>
               ))
           )}
        </div>

        {/* SERVICE PROTECTION LIST (Now Live) */}
        <div className="lg:col-span-3 space-y-4">
          <div className="flex items-center justify-between mb-4 px-2 text-[10px] font-black text-slate-500 uppercase tracking-widest italic transition-colors duration-500">
            <div className="flex items-center gap-2">
                <ShieldCheck className="h-3 w-3" /> Protection Status: <span className="text-slate-900 dark:text-white ml-1 transition-colors duration-500">{selectedNode?.hostname || 'Select Node'}</span>
            </div>
          </div>

          {loading ? (
             <div className="py-20 text-center flex flex-col items-center justify-center transition-colors duration-500">
                 <RotateCw className="h-8 w-8 text-cyan-600/30 dark:text-cyan-500/30 animate-spin mb-4" />
                 <span className="text-xs font-bold text-slate-500 uppercase tracking-widest">Scanning Processes...</span>
             </div>
          ) : services.length === 0 ? (
             <div className="py-20 text-center text-xs font-bold text-slate-500 uppercase tracking-widest border border-slate-300 dark:border-white/5 border-dashed rounded-[2rem] bg-slate-50 dark:bg-[#0B1120]/50 transition-colors duration-500">
                 No active services found on this node.
             </div>
          ) : (
             services.map((svc: any) => (
               <div key={svc.id} className={`bg-white dark:bg-[#0B1120] border rounded-[2rem] p-6 flex items-center justify-between transition-all duration-300 group shadow-sm dark:shadow-none ${svc.armed ? 'border-cyan-300 dark:border-cyan-500/30' : 'border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/20'}`}>
                 <div className="flex items-center gap-5">
                     <div className={`p-4 rounded-2xl bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/5 shadow-inner transition-colors duration-500 ${svc.armed ? 'text-cyan-600 dark:text-cyan-400 shadow-sm dark:shadow-[inset_0_0_20px_rgba(6,182,212,0.1)]' : 'text-slate-400 dark:text-slate-600'}`}>
                       <Zap className="h-6 w-6" />
                     </div>
                     <div>
                       <div className="flex items-center gap-3">
                         <h3 className="text-xl font-black text-slate-900 dark:text-white tracking-tighter uppercase italic transition-colors duration-500">{svc.name}</h3>
                         <Badge className={`text-[8px] font-black transition-colors duration-500 ${svc.status === 'HEALTHY' ? 'bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20' : 'bg-orange-100 dark:bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-200 dark:border-orange-500/20 animate-pulse'}`}>
                           {svc.status}
                         </Badge>
                       </div>
                       <div className="flex gap-4 mt-2">
                          <span className="text-[9px] font-black text-slate-500 flex items-center gap-1 uppercase tracking-widest transition-colors duration-500">
                             <RotateCw className="h-3 w-3" /> {svc.fixes} Auto-Fixes
                          </span>
                          <span className="text-[9px] font-black text-slate-500 flex items-center gap-1 uppercase tracking-widest transition-colors duration-500">
                             <Clock className="h-3 w-3" /> Last: {svc.lastFix}
                          </span>
                       </div>
                     </div>
                 </div>

                 <div className="flex items-center gap-6">
                     <div className="flex flex-col items-center gap-1.5 cursor-pointer group/toggle" onClick={() => toggleArmed(svc.id, svc.name)}>
                       <span className={`text-[8px] font-black uppercase tracking-widest transition-colors duration-300 ${svc.armed ? 'text-cyan-600 dark:text-cyan-400' : 'text-slate-400 dark:text-slate-600'}`}>
                         {svc.armed ? 'ARMED' : 'DISARMED'}
                       </span>
                       <div className={`h-6 w-12 rounded-full flex items-center px-1 transition-all duration-300 ${svc.armed ? 'bg-cyan-500 dark:bg-cyan-600 shadow-[0_0_15px_#06b6d4]' : 'bg-slate-300 dark:bg-slate-800'}`}>
                         <div className={`h-4 w-4 bg-white rounded-full transition-all duration-300 transform ${svc.armed ? 'translate-x-6' : 'translate-x-0'}`} />
                       </div>
                     </div>
                     <button className="p-3 bg-slate-50 dark:bg-black rounded-xl border border-slate-200 dark:border-white/5 text-slate-500 hover:text-slate-900 dark:hover:text-white hover:border-slate-300 dark:hover:border-white/20 transition-all shadow-sm dark:shadow-md" title="Heal Settings">
                       <Settings className="h-4 w-4" />
                     </button>
                 </div>
               </div>
             ))
          )}

          {/* RECENT INCIDENTS MINI-FEED (Mocked for now) */}
          <div className="mt-8 bg-slate-50 dark:bg-black/20 border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 transition-colors duration-500">
             <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-6 flex items-center gap-2 transition-colors duration-500">
                <Terminal className="h-3 w-3" /> Recent Healing Incidents
             </h3>
             <div className="space-y-4">
                <IncidentRow time="12:42 PM" node="PROD-WEB-01" service="NGINX" result="Fixed (Worker Timeout)" color="text-green-600 dark:text-green-400" />
                <IncidentRow time="11:15 AM" node="PROD-WEB-01" service="PHP-FPM" result="Restarted (Memory Leak)" color="text-cyan-600 dark:text-cyan-400" />
                <IncidentRow time="09:30 AM" node="PROD-DB-01" service="REDIS" result="Monitor Only (CPU Spike)" color="text-slate-500 dark:text-slate-500" />
             </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatCard({ title, value, sub, icon }: any) {
  return (
    <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-[2rem] shadow-md dark:shadow-xl hover:bg-slate-50 dark:hover:bg-white/[0.02] transition-all duration-300 group">
      <div className="flex justify-between items-start mb-4">
        <div className="p-3 bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/5 rounded-2xl shadow-inner group-hover:scale-110 transition-transform duration-300">
          {icon}
        </div>
        <span className="text-[9px] font-black text-slate-500 dark:text-slate-600 uppercase tracking-widest transition-colors duration-500">{sub}</span>
      </div>
      <div className="text-3xl font-black text-slate-900 dark:text-white italic tracking-tighter mb-1 transition-colors duration-500">{value}</div>
      <div className="text-[10px] font-black text-slate-500 uppercase tracking-widest transition-colors duration-500">{title}</div>
    </div>
  )
}

function IncidentRow({ time, node, service, result, color }: any) {
  return (
    <div className="flex items-center justify-between border-b border-slate-200 dark:border-white/[0.02] pb-3 text-[10px] font-mono transition-colors duration-500">
       <div className="flex gap-4">
          <span className="text-slate-500 dark:text-slate-600 transition-colors duration-500">{time}</span>
          <span className="text-slate-900 dark:text-white font-bold transition-colors duration-500">{node}</span>
          <span className="text-slate-400">/</span>
          <span className="text-cyan-600 dark:text-cyan-400 transition-colors duration-500">{service}</span>
       </div>
       <span className={`${color} transition-colors duration-500`}>{result}</span>
    </div>
  )
}
