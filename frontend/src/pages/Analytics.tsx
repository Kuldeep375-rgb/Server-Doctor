import { useState, useEffect } from "react";
import { TrendingUp, LineChart, Server, ShieldCheck, AlertTriangle, Cpu, Droplet } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import axios from "axios";
import { API_BASE, authHeaders } from "@/lib/api";


export default function Analytics() {
  const [fleetRisk, setFleetRisk] = useState<any>(null);
  const [ramLeaks, setRamLeaks] = useState<any>(null); // 🟢 NEW STATE FOR RAM LEAKS
  const [loading, setLoading] = useState(true);

  // Fetch Real Fleet Risk Data from Server Doctor
  useEffect(() => {
    const fetchData = async () => {
      try {
        const [diskRes, ramRes] = await Promise.all([
            axios.get(`${API_BASE}/api/v1/analytics/fleet-risk`, { headers: authHeaders() }),
            axios.get(`${API_BASE}/api/v1/analytics/ram-leaks`, { headers: authHeaders() })
        ]);
        setFleetRisk(diskRes.data);
        setRamLeaks(ramRes.data);
      } catch (error) {
        console.error("Failed to fetch analytical models");
      } finally {
        setLoading(false);
      }
    };
    fetchData();
    const interval = setInterval(fetchData, 30000); // Refresh every 30s
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      {/* Slim header — big title removed; the forecasts below use linear regression, not AI */}
      <p className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">
        Predictive Analytics
      </p>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* 🟢 UPGRADE 1: GLOBAL FLEET DISK RISK CARD */}
          <div className={`border p-8 rounded-[2rem] relative overflow-hidden flex flex-col justify-center shadow-sm dark:shadow-none transition-colors duration-500 ${fleetRisk?.high_risk_count > 0 ? 'bg-red-50 dark:bg-gradient-to-br dark:from-red-900/20 dark:to-[#0B1120] border-red-200 dark:border-red-500/30' : 'bg-green-50 dark:bg-gradient-to-br dark:from-green-900/10 dark:to-[#0B1120] border-green-200 dark:border-green-500/20'}`}>
              <div className="absolute top-0 right-0 p-6 opacity-[0.03] dark:opacity-5 transition-opacity duration-500"><Server className="h-40 w-40 text-slate-900 dark:text-white" /></div>

              <h3 className="text-[10px] font-black text-slate-600 dark:text-slate-400 uppercase tracking-widest mb-4 flex items-center gap-2 transition-colors duration-500">
                 <Server className="h-3 w-3" /> Storage Overflow Risk
              </h3>

              {loading ? (
                  <div className="text-xl font-bold text-slate-600 dark:text-slate-400 animate-pulse transition-colors duration-500">Scanning disk matrices...</div>
              ) : fleetRisk?.high_risk_count === 0 ? (
                  <>
                      <div className="text-4xl font-black text-slate-900 dark:text-white tracking-tighter italic mb-2 flex items-center gap-3 transition-colors duration-500">
                          <ShieldCheck className="text-green-700 dark:text-green-500 h-10 w-10 transition-colors duration-500"/> 100% Disk Stable
                      </div>
                      <div className="text-sm font-bold text-green-700 dark:text-green-400 transition-colors duration-500">
                          Based on 7-day linear regression, no nodes will hit 100% capacity soon.
                      </div>
                  </>
              ) : (
                  <>
                      <div className="text-4xl font-black text-red-700 dark:text-red-500 tracking-tighter italic mb-2 flex items-center gap-3 transition-colors duration-500">
                          <AlertTriangle className="h-10 w-10"/> {fleetRisk?.high_risk_count} Storage Alerts
                      </div>
                      <div className="text-sm font-bold text-red-700 dark:text-red-400 flex items-center gap-2 mb-6 transition-colors duration-500">
                          <TrendingUp className="h-4 w-4" /> Hard-drives expanding towards 100% capacity.
                      </div>

                      <div className="space-y-4 relative z-10">
                          {fleetRisk?.nodes.map((node: any, idx: number) => (
                              <div key={idx} className="flex flex-col bg-white dark:bg-black/40 border border-red-200 dark:border-red-500/20 p-4 rounded-xl shadow-sm dark:shadow-none transition-colors duration-500">
                                  <div className="flex justify-between items-center mb-2">
                                      <span className="font-mono text-xs font-bold text-slate-900 dark:text-white uppercase transition-colors duration-500">{node.node_id}</span>
                                      <div className="flex items-center gap-3">
                                          <Badge className="bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400 border-none text-[10px] transition-colors duration-500">Disk: {node.current}%</Badge>
                                          <span className="text-[10px] font-bold text-red-700 dark:text-red-300 transition-colors duration-500">IN {node.days_left} DAYS</span>
                                      </div>
                                  </div>
                                  <div className="text-[11px] font-black text-red-700 dark:text-red-500 bg-red-100 dark:bg-red-950/40 border border-red-200 dark:border-red-500/20 p-2 rounded-lg inline-flex items-center gap-2 uppercase tracking-wide transition-colors duration-500">
                                      🚨 WILL RUN OUT OF SPACE ON {node.death_date}
                                  </div>
                              </div>
                          ))}
                      </div>
                  </>
              )}
          </div>

          {/* 🟢 UPGRADE 2: RAM LEAK PREDICTION CARD */}
          <div className={`border p-8 rounded-[2rem] relative overflow-hidden flex flex-col justify-center shadow-sm dark:shadow-none transition-colors duration-500 ${ramLeaks?.leak_count > 0 ? 'bg-amber-50 dark:bg-gradient-to-br dark:from-amber-900/20 dark:to-[#0B1120] border-amber-200 dark:border-amber-500/30' : 'bg-green-50 dark:bg-gradient-to-br dark:from-green-900/10 dark:to-[#0B1120] border-green-200 dark:border-green-500/20'}`}>
              <div className="absolute top-0 right-0 p-6 opacity-[0.03] dark:opacity-5 transition-opacity duration-500"><Cpu className="h-40 w-40 text-slate-900 dark:text-white" /></div>

              <h3 className="text-[10px] font-black text-slate-600 dark:text-slate-400 uppercase tracking-widest mb-4 flex items-center gap-2 transition-colors duration-500">
                 <Droplet className="h-3 w-3" /> RAM Leak Assessment (24H Trend)
              </h3>

              {loading ? (
                  <div className="text-xl font-bold text-slate-600 dark:text-slate-400 animate-pulse transition-colors duration-500">Analyzing memory patterns...</div>
              ) : ramLeaks?.leak_count === 0 ? (
                  <>
                      <div className="text-4xl font-black text-slate-900 dark:text-white tracking-tighter italic mb-2 flex items-center gap-3 transition-colors duration-500">
                          <ShieldCheck className="text-green-700 dark:text-green-500 h-10 w-10 transition-colors duration-500"/> Zero RAM Leaks
                      </div>
                      <div className="text-sm font-bold text-green-700 dark:text-green-400 transition-colors duration-500">
                          Based on 24-hour analysis, no persistent memory leaks detected across the fleet.
                      </div>
                  </>
              ) : (
                  <>
                      <div className="text-4xl font-black text-amber-700 dark:text-amber-500 tracking-tighter italic mb-2 flex items-center gap-3 transition-colors duration-500">
                          <AlertTriangle className="h-10 w-10"/> {ramLeaks?.leak_count} Memory Leaks
                      </div>
                      <div className="text-sm font-bold text-amber-700 dark:text-amber-400 flex items-center gap-2 mb-6 transition-colors duration-500">
                          <TrendingUp className="h-4 w-4" /> Continuous upward RAM trend detected. OOM crash imminent.
                      </div>

                      <div className="space-y-4 relative z-10">
                          {ramLeaks?.nodes.map((node: any, idx: number) => (
                              <div key={idx} className="flex flex-col bg-white dark:bg-black/40 border border-amber-200 dark:border-amber-500/20 p-4 rounded-xl shadow-sm dark:shadow-none transition-colors duration-500">
                                  <div className="flex justify-between items-center mb-2">
                                      <span className="font-mono text-xs font-bold text-slate-900 dark:text-white uppercase transition-colors duration-500">{node.node_id}</span>
                                      <div className="flex items-center gap-3">
                                          <Badge className="bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 border-none text-[10px] transition-colors duration-500">RAM: {node.current_ram}%</Badge>
                                          <span className="text-[10px] font-bold text-amber-700 dark:text-amber-300 transition-colors duration-500">IN {node.hours_left} HOURS</span>
                                      </div>
                                  </div>
                                  <div className="text-[11px] font-black text-amber-700 dark:text-amber-500 bg-amber-100 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-500/20 p-2 rounded-lg inline-flex items-center gap-2 uppercase tracking-wide transition-colors duration-500">
                                      🚨 OUT OF MEMORY (OOM) CRASH AT: {node.crash_date}
                                  </div>
                              </div>
                          ))}
                      </div>
                  </>
              )}
          </div>
      </div>

      {/* EXPLANATION CARD */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-8 rounded-[2rem] shadow-sm dark:shadow-none transition-colors duration-500">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase italic tracking-wider flex items-center gap-2 mb-4 transition-colors duration-500">
              <LineChart className="h-4 w-4 text-cyan-700 dark:text-cyan-400 transition-colors duration-500" /> How This Works (0% Agent Load)
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed max-w-4xl transition-colors duration-500">
              Server Doctor does not run heavy Machine Learning algorithms on your agent nodes. Instead, the backend analyzes historical telemetry data stored in the database. It uses a mathematical model called <strong>Linear Regression</strong> to calculate the growth slope of Disk and RAM usage and predict when capacity will run out. The analysis runs on the backend, not on the agent nodes.
          </p>
      </div>

    </div>
  );
}
