import { useState, useEffect } from "react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

export function ActivityChart() {
  const [data, setData] = useState([]);
  const [status, setStatus] = useState("📡 Scanning Server Doctor Database...");

  useEffect(() => {
    const fetchLivePulse = async () => {
      try {
        const apiBase = `${window.location.protocol}//${window.location.hostname}:8001`;
        const nodesRes = await fetch(`${apiBase}/api/v1/nodes`);
        if (!nodesRes.ok) throw new Error("Backend Error");
        const nodes = await nodesRes.json();
        
        if (nodes.length === 0) {
          setStatus("❌ No Active Agents Found.");
          setData([]);
          return;
        }

        const activeNodeId = nodes[0].id;
        const statsRes = await fetch(`${apiBase}/api/v1/nodes/${activeNodeId}/stats`);
        if (statsRes.ok) {
          const stats = await statsRes.json();
          if (stats.length === 0) {
             setStatus(`⏳ Agent [${activeNodeId}] connected. Waiting for data...`);
          } else {
             setData(stats);
             setStatus(""); // Data aate hi message hata do
          }
        }
      } catch (e) {
        setStatus("⚠️ Connection Failed. Check Server Doctor Backend.");
      }
    };
    
    fetchLivePulse();
    const interval = setInterval(fetchLivePulse, 2000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-5 rounded-2xl shadow-xl w-full">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-white">Live Pulse Engine</h3>
          <p className="text-xs text-slate-400 mt-0.5">Real-Time Telemetry Stream</p>
        </div>
      </div>
      
      {status ? (
        <div className="flex items-center justify-center h-[280px] w-full text-emerald-400 font-mono text-sm border border-dashed border-slate-700 rounded-lg bg-slate-900/50">
           <span className="animate-pulse">{status}</span>
        </div>
      ) : (
        /* 🟢 100% WORKING FIX: Height wapas explicitly 280 number mein di hai, ab ye console error nahi dega */
        <ResponsiveContainer width="100%" height={280}>
          <AreaChart data={data} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="colorCpu" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00f2ff" stopOpacity={0.6}/>
                <stop offset="95%" stopColor="#00f2ff" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorRam" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10b981" stopOpacity={0.6}/>
                <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            <XAxis dataKey="time" stroke="#64748b" fontSize={12} tickLine={false} axisLine={false} />
            <YAxis stroke="#64748b" fontSize={12} tickLine={false} axisLine={false} unit="%" />
            <Tooltip
              contentStyle={{ backgroundColor: "#020617", borderColor: "#1e293b", color: "#f8fafc", borderRadius: "8px" }}
              itemStyle={{ color: "#e2e8f0" }}
            />
            <Area type="monotone" dataKey="cpu" stroke="#00f2ff" fillOpacity={1} fill="url(#colorCpu)" strokeWidth={2} isAnimationActive={false} />
            <Area type="monotone" dataKey="ram" stroke="#10b981" fillOpacity={1} fill="url(#colorRam)" strokeWidth={2} isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}
