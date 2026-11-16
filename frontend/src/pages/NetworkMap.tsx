import { useState, useEffect } from "react";
import { Share2, Server, Activity, ShieldCheck } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger, TooltipProvider } from "@/components/ui/tooltip";
import axios from "axios";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

export default function NetworkMap() {
  const [nodes, setNodes] = useState<any[]>([]);
  const [links, setLinks] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  // FETCH REALTIME NODES FROM MASTERBRAIN
  useEffect(() => {
    const fetchTopology = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes`);
        // Handle API response (assume it returns an array or object of nodes)
        const nodesList = Array.isArray(res.data) ? res.data : Object.values(res.data || {});

        // 1. MASTERBRAIN IS ALWAYS AT THE CENTER (50%, 50%)
        const masterNode = {
            id: 'master', x: 50, y: 50, name: "MASTERBRAIN",
            ip: "192.168.56.20", type: "core", status: "online", load: "1%"
        };

        // 2. DYNAMICALLY ARRANGE AGENTS IN A CIRCLE USING MATH (SIN/COS)
        const radius = 35; // 35% distance from center
        const centerX = 50;
        const centerY = 50;

        const dynamicNodes = nodesList.map((node: any, index: number) => {
            const angle = (index / (nodesList.length || 1)) * 2 * Math.PI; // Divide 360 degrees
            const x = centerX + radius * Math.cos(angle);
            const y = centerY + radius * Math.sin(angle);

            return {
                id: node.node_id || `node-${index}`,
                x: x,
                y: y,
                name: node.hostname || "UNKNOWN-NODE",
                ip: node.ip_address || "0.0.0.0",
                type: "node",
                status: node.is_online ? "online" : "offline",
                cpu: `${Math.round(node.cpu_usage || 0)}%`,
                ram: `${Math.round(node.ram_usage || 0)}%`
            };
        });

        // 3. CREATE LINKS (From Master to every active Node)
        const dynamicLinks = dynamicNodes.map(n => ({
            from: 'master',
            to: n.id,
            status: n.status,
            latency: n.status === 'online' ? `${Math.floor(Math.random() * 5) + 1}ms` : 'TIMEOUT' // Simulated latency for UI feel
        }));

        setNodes([masterNode, ...dynamicNodes]);
        setLinks(dynamicLinks);
      } catch (error) {
        console.error("Failed to fetch topology data");
      } finally {
        setLoading(false);
      }
    };

    fetchTopology();
    const interval = setInterval(fetchTopology, 5000); // Live refresh every 5s
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6 h-[calc(100vh-140px)] flex flex-col transition-colors duration-500">
      <div>
        <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
           <Share2 className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Live Topology
        </h1>
        <p className="text-slate-500 mt-2 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Real-time infrastructure interconnectivity map (Zero Agent Load).</p>
      </div>

      <div className="flex-1 bg-slate-50 dark:bg-[#020617] border border-slate-200 dark:border-white/5 rounded-3xl relative overflow-hidden shadow-md dark:shadow-2xl transition-colors duration-500">
        {/* BACKGROUND GRID */}
        <div className="absolute inset-0 bg-[linear-gradient(to_right,#e2e8f0_1px,transparent_1px),linear-gradient(to_bottom,#e2e8f0_1px,transparent_1px)] dark:bg-[linear-gradient(to_right,#0f172a_1px,transparent_1px),linear-gradient(to_bottom,#0f172a_1px,transparent_1px)] bg-[size:4rem_4rem] opacity-40 dark:opacity-20 transition-colors duration-500"></div>

        {loading && <div className="absolute inset-0 flex items-center justify-center text-cyan-600 dark:text-cyan-400 font-black tracking-widest animate-pulse z-50 transition-colors duration-500">SCANNING INFRASTRUCTURE...</div>}

        {/* SVG LAYER FOR LINES */}
        <svg className="absolute inset-0 w-full h-full pointer-events-none">
          {links.map((link, i) => {
             const start = nodes.find(n => n.id === link.from);
             const end = nodes.find(n => n.id === link.to);
             if(!start || !end) return null;

             const x1 = `${start.x}%`; const y1 = `${start.y}%`;
             const x2 = `${end.x}%`; const y2 = `${end.y}%`;

             return (
               <g key={i}>
                 {/* Base Line */}
                 <line x1={x1} y1={y1} x2={x2} y2={y2} strokeWidth="1" strokeOpacity="0.3" className={link.status === 'online' ? 'stroke-cyan-500 dark:stroke-cyan-400' : 'stroke-red-500'} />

                 {/* Animated Pulse (Only if online) */}
                 {link.status === 'online' && (
                     <line x1={x1} y1={y1} x2={x2} y2={y2} strokeWidth="2" strokeDasharray="10,10" className="animate-pulse stroke-cyan-500 dark:stroke-cyan-400" />
                 )}

                 {/* Latency Label */}
                 <foreignObject x={`${(start.x + end.x) / 2 - 2}%`} y={`${(start.y + end.y) / 2 - 2}%`} width="50" height="20">
                    <div className={`bg-white/80 dark:bg-slate-900/80 text-[8px] font-bold px-1 rounded border border-slate-200 dark:border-white/5 text-center backdrop-blur-md transition-colors duration-500 shadow-sm dark:shadow-none ${link.status === 'online' ? 'text-slate-600 dark:text-slate-400' : 'text-red-600 dark:text-red-500'}`}>
                       {link.latency}
                    </div>
                 </foreignObject>
               </g>
             );
          })}
        </svg>

        {/* NODES LAYER */}
        {nodes.map((node) => (
           <div
             key={node.id}
             className="absolute transform -translate-x-1/2 -translate-y-1/2 cursor-pointer group"
             style={{ left: `${node.x}%`, top: `${node.y}%` }}
           >
              <TooltipProvider>
                 <Tooltip>
                    <TooltipTrigger>
                        <div className="flex flex-col items-center gap-2">
                           {/* Icon Circle */}
                           <div className="relative">
                              <div className={`h-14 w-14 rounded-full border-2 flex items-center justify-center bg-white dark:bg-[#020617] relative z-10 transition-all duration-300 group-hover:scale-110 shadow-md dark:shadow-none ${
                                  node.type === 'core' ? 'border-cyan-500 shadow-[0_0_20px_rgba(6,182,212,0.3)] dark:shadow-[0_0_30px_rgba(8,145,178,0.4)]' :
                                  node.status === 'offline' ? 'border-red-500 shadow-[0_0_20px_rgba(239,68,68,0.3)] dark:shadow-[0_0_30px_rgba(239,68,68,0.4)]' :
                                  'border-slate-300 dark:border-slate-700 group-hover:border-cyan-400'
                              }`}>
                                 {node.type === 'core' ? <ShieldCheck className="h-7 w-7 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> :
                                  node.status === 'offline' ? <Server className="h-6 w-6 text-red-600 dark:text-red-500 transition-colors duration-500" /> :
                                  <Server className="h-6 w-6 text-slate-400 dark:text-slate-300 group-hover:text-cyan-600 dark:group-hover:text-cyan-400 transition-colors duration-300" />}
                              </div>
                              {/* Pulse Ring for Master/Online */}
                              {node.status === 'online' && <div className="absolute inset-0 rounded-full border border-cyan-500 animate-ping opacity-30 dark:opacity-20 transition-opacity duration-500"></div>}
                           </div>

                           {/* Label Plate */}
                           <div className="bg-white/90 dark:bg-slate-900/90 backdrop-blur-md border border-slate-200 dark:border-white/10 px-3 py-1.5 rounded-lg text-center shadow-md dark:shadow-xl transition-colors duration-500">
                              <p className={`text-[9px] font-black uppercase tracking-wider transition-colors duration-500 ${node.status === 'offline' ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-white'}`}>{node.name}</p>
                              <p className="text-[8px] text-cyan-600 dark:text-cyan-500 font-mono mt-0.5 transition-colors duration-500">{node.ip}</p>
                           </div>
                        </div>
                    </TooltipTrigger>

                    {/* TOOLTIP HOVER DATA */}
                    <TooltipContent className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-4 min-w-[200px] shadow-xl dark:shadow-2xl transition-colors duration-500">
                       <div className="space-y-2">
                          <p className="text-xs font-black text-slate-900 dark:text-white uppercase border-b border-slate-100 dark:border-white/10 pb-2 mb-2 flex items-center gap-2 transition-colors duration-500">
                             <Activity className="h-3 w-3" /> {node.name} Details
                          </p>
                          <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-[10px] transition-colors duration-500">
                             <span className="text-slate-500">Status:</span>
                             <span className={`font-bold uppercase transition-colors duration-500 ${node.status === 'online' ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-500'}`}>{node.status}</span>

                             <span className="text-slate-500">CPU Usage:</span>
                             <span className="text-slate-900 dark:text-white font-mono transition-colors duration-500">{node.cpu || 'N/A'}</span>

                             <span className="text-slate-500">RAM Usage:</span>
                             <span className="text-slate-900 dark:text-white font-mono transition-colors duration-500">{node.ram || 'N/A'}</span>
                          </div>
                       </div>
                    </TooltipContent>
                 </Tooltip>
              </TooltipProvider>
           </div>
        ))}
      </div>
    </div>
  );
}
