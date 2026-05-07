import { useEffect, useState } from 'react';
import axios from 'axios';
import { Activity, Cpu, Database, Server, Zap, ArrowUpRight, ArrowDownRight, HardDrive, DownloadCloud } from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import { toast } from 'sonner';

const API_BASE = "http://192.168.56.20:8001";

export default function Dashboard() {
  const [stats, setStats] = useState({
    total_nodes: 0, online_nodes: 0, avg_cpu: 0, avg_ram: 0, avg_disk: 0
  });
  const [graphData, setGraphData] = useState([]);
  const [timeRange, setTimeRange] = useState('live');

  // Check current theme for chart tooltip styling
  const [isDark, setIsDark] = useState(false);

  useEffect(() => {
    // A simple observer to check if the 'dark' class is on the HTML element
    const checkTheme = () => setIsDark(document.documentElement.classList.contains('dark'));
    checkTheme(); // Initial check
    
    const observer = new MutationObserver(checkTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const sRes = await axios.get(`${API_BASE}/api/v1/dashboard/summary`);
        setStats(sRes.data);
        const gRes = await axios.get(`${API_BASE}/api/v1/fleet/stats?range=${timeRange}`);
        setGraphData(gRes.data);
      } catch (e) { console.error("Sync Error:", e); }
    };
    fetchData();
    let interval: any;
    if (timeRange === 'live') { interval = setInterval(fetchData, 3000); }
    return () => clearInterval(interval);
  }, [timeRange]);

  const downloadReport = async () => {
    const toastId = toast.loading("Downloading Enterprise Report...");
    try {
      const res = await axios.get(`${API_BASE}/api/v1/report?range=${timeRange}`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `ServerDoctor_Fleet_Report_${timeRange.toUpperCase()}.csv`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      toast.success(`Report downloaded successfully!`, { id: toastId });
    } catch (error) { toast.error("Failed to generate report.", { id: toastId }); }
  };

  return (
    <div className="space-y-8 pb-12 transition-colors duration-500">
      <div className="flex justify-between items-end">
        <div>
          <h1 className="text-4xl font-black text-slate-900 dark:text-white italic tracking-tighter uppercase transition-colors duration-500">Executive Dashboard</h1>
          <p className="text-[10px] font-black text-slate-500 dark:text-slate-400 uppercase tracking-[0.3em] mt-1 transition-colors duration-500">Real-Time Infrastructure Intelligence</p>
        </div>
        <div className="flex items-center gap-2 px-4 py-2 bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 rounded-xl transition-colors duration-500">
           <div className={`w-2 h-2 rounded-full ${timeRange === 'live' ? 'bg-cyan-500 animate-ping' : 'bg-slate-500'}`} />
           <span className="text-[10px] font-black text-cyan-600 dark:text-cyan-400 uppercase tracking-widest">
             {timeRange === 'live' ? 'Live Sync Active' : 'Historical Data'}
           </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {[
          { label: "Fleet Status", val: `${stats.online_nodes}/${stats.total_nodes}`, icon: Server, color: "text-cyan-600 dark:text-cyan-400", trend: "+0.0% FROM LAST HOUR", isUp: true },
          { label: "Avg CPU Load", val: `${stats.cpuUsage || 0}%`, icon: Cpu, color: "text-purple-600 dark:text-purple-400", trend: "LIVE ENGINE", isUp: true },
          { label: "Memory Usage", val: `${stats.memoryUsage || 0}%`, icon: Database, color: "text-amber-500 dark:text-yellow-400", trend: "LIVE ENGINE", isUp: true },
          { label: "Avg Disk Usage", val: `${stats.diskUsage || 0}%`, icon: HardDrive, color: "text-emerald-600 dark:text-emerald-400", trend: "LIVE ENGINE", isUp: true },
        ].map((item, i) => (
          <div key={i} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-[2rem] shadow-sm hover:shadow-md dark:shadow-none transition-all duration-500">
            <item.icon className={`h-5 w-5 ${item.color} mb-4 transition-colors duration-500`} />
            <p className="text-[10px] font-black text-slate-500 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">{item.label}</p>
            <h3 className="text-3xl font-black text-slate-900 dark:text-white mt-1 italic transition-colors duration-500">{item.val}</h3>
            <div className={`mt-4 flex items-center text-[9px] font-black uppercase tracking-wider transition-colors duration-500 ${item.isUp ? 'text-cyan-600 dark:text-cyan-400' : 'text-red-600 dark:text-red-500'}`}>
              {item.isUp ? <ArrowUpRight className="h-3 w-3 mr-1" /> : <ArrowDownRight className="h-3 w-3 mr-1" />}
              {item.trend}
            </div>
          </div>
        ))}
      </div>

      {/* Main Chart Card */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-8 rounded-[2.5rem] shadow-md dark:shadow-2xl transition-all duration-500">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-8 gap-4">
          <div>
            <h2 className="text-xl font-black text-slate-900 dark:text-white uppercase italic mb-1 flex items-center gap-3 transition-colors duration-500">
              <Zap className="h-6 w-6 text-cyan-500" /> Infrastructure Aggregate Pulse
            </h2>
            <p className="text-[9px] font-black text-slate-500 dark:text-slate-400 uppercase tracking-widest ml-9 transition-colors duration-500">MODE: AVERAGE ACROSS {stats.online_nodes} ACTIVE NODES</p>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
              {[
                { id: 'live', label: 'LIVE' },
                { id: '24h', label: '24 HOURS' },
                { id: '7d', label: '7 DAYS' },
                { id: '30d', label: '1 MONTH' }
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setTimeRange(tab.id)}
                  className={`px-4 py-1.5 rounded-lg text-[9px] font-black tracking-widest transition-all duration-300 ${
                    timeRange === tab.id
                      ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm border border-slate-200 dark:border-cyan-500/30'
                      : 'text-slate-500 hover:text-slate-900 dark:hover:text-white border border-transparent'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <button onClick={downloadReport} className="p-2 bg-white dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700 transition-all text-slate-600 dark:text-slate-300">
               <DownloadCloud className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="h-[350px] w-full min-h-[350px]">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={graphData}>
              <defs>
                <linearGradient id="cpu" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/><stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/></linearGradient>
                <linearGradient id="ram" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#a855f7" stopOpacity={0.4}/><stop offset="95%" stopColor="#a855f7" stopOpacity={0}/></linearGradient>
                <linearGradient id="disk" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#10b981" stopOpacity={0.4}/><stop offset="95%" stopColor="#10b981" stopOpacity={0}/></linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="currentColor" className="text-slate-200 dark:text-white/5 transition-colors duration-500" vertical={false} />
              <XAxis dataKey="time" stroke={isDark ? "#64748b" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} />
              <YAxis stroke={isDark ? "#64748b" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} unit="%" />
              <Tooltip 
                contentStyle={{ 
                  backgroundColor: isDark ? '#0f172a' : '#ffffff', 
                  border: isDark ? '1px solid #1e293b' : '1px solid #e2e8f0', 
                  borderRadius: '12px',
                  color: isDark ? '#f8fafc' : '#0f172a',
                  boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)'
                }}
                itemStyle={{ fontWeight: 'bold' }}
              />
              <Legend iconType="circle" wrapperStyle={{ fontSize: '11px', fontWeight: 'bold', paddingTop: '20px', color: isDark ? '#94a3b8' : '#475569' }} />
              <Area type="monotone" dataKey="cpu" name="Avg CPU" stroke="#06b6d4" strokeWidth={3} fill="url(#cpu)" isAnimationActive={false} />
              <Area type="monotone" dataKey="ram" name="Avg RAM" stroke="#a855f7" strokeWidth={3} fill="url(#ram)" isAnimationActive={false} />
              <Area type="monotone" dataKey="disk" name="Avg Disk" stroke="#10b981" strokeWidth={3} fill="url(#disk)" isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
