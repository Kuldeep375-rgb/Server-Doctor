import { useState, useEffect } from "react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

/**
 * Server Doctor - LIVE Activity Chart
 * Connected directly to Server Doctor Engine (56.20)
 */

export function ActivityChart() {
  // 🟢 LIVE DATA STATE: Mock data hata diya, ab yahan asli data aayega
  const [liveData, setLiveData] = useState([]);

  useEffect(() => {
    const fetchGraphData = async () => {
      try {
        // Server Doctor (56.20) se 'KULDEEPAGENT' ka live data fetch karo
        const response = await fetch(`${window.location.protocol}//${window.location.hostname}:8001/api/v1/nodes/${activeNodeId}/stats`);
        if (response.ok) {
          const data = await response.json();
          setLiveData(data);
        }
      } catch (error) {
        console.error("Server Doctor se connect nahi ho paya:", error);
      }
    };

    fetchGraphData(); // Pehli baar turant fetch karo
    const interval = setInterval(fetchGraphData, 2000); // Har 2 second mein update karo

    return () => clearInterval(interval);
  }, []);

  return (
    <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-5 rounded-2xl shadow-xl">
      <div className="flex items-center justify-between mb-6">
        <div>
          <h3 className="text-sm font-semibold text-white">Server Doctor | Live Pulse</h3>
          <p className="text-xs text-slate-400 mt-0.5">Live CPU & RAM metrics from Server Doctor</p>
        </div>
        <div className="flex gap-4 text-xs">
          <div className="flex items-center gap-1.5">
            <div className="h-2 w-2 rounded-full bg-[#00f2ff]" />
            <span className="text-slate-400">CPU Load</span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="h-2 w-2 rounded-full bg-[#10b981]" />
            <span className="text-slate-400">RAM Usage</span>
          </div>
        </div>
      </div>
      <ResponsiveContainer width="100%" height={280}>
        {/* 🟢 DATA BINDING: Yahan nakli data ki jagah liveData variable daal diya */}
        <AreaChart data={liveData} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="cpuGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#00f2ff" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#00f2ff" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="ramGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
          <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
          <YAxis stroke="#64748b" fontSize={11} tickLine={false} unit="%" />
          <Tooltip
            contentStyle={{
              backgroundColor: "#020617",
              border: "1px solid #1e293b",
              borderRadius: "8px",
              fontSize: "12px",
              color: "#f1f5f9",
            }}
          />
          {/* 🟢 HACKER FEEL: isAnimationActive={false} kiya taaki line ekdum sharp aur instant update ho bina glitch ke */}
          <Area type="monotone" dataKey="cpu" stroke="#00f2ff" fill="url(#cpuGradient)" strokeWidth={2} isAnimationActive={false} />
          <Area type="monotone" dataKey="ram" stroke="#10b981" fill="url(#ramGradient)" strokeWidth={2} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
