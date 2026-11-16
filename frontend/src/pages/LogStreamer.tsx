import { useState, useEffect, useRef } from "react";
import { ScrollText, Pause, Play, Download, Search, Eraser, Wifi, WifiOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/context/AuthContext";
import { Lock } from "lucide-react";

export default function LogStreamer() {
  const { user } = useAuth();
  const canDownload = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("report_telemetry");
  const [logs, setLogs] = useState<any[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("ALL");

  const [connectionStatus, setConnectionStatus] = useState<"CONNECTING" | "CONNECTED" | "RECONNECTING">("CONNECTING");

  const scrollRef = useRef<HTMLDivElement>(null);
  const isPausedRef = useRef(isPaused);
  useEffect(() => { isPausedRef.current = isPaused; }, [isPaused]);

  // 🟢 TITANIUM FIX: Shorter Date Format for UI (e.g. "Mar 28 14:30:22")
  const getTimestamp = () => {
      const now = new Date();
      return now.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  };

  useEffect(() => {
    let ws: WebSocket;
    let reconnectTimer: NodeJS.Timeout;

    const connectWS = () => {
      setConnectionStatus("CONNECTING");
      const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${wsProto}//${window.location.hostname}:8001/api/v1/watchdog/telemetry/stream`);

      ws.onopen = () => {
        setConnectionStatus("CONNECTED");
      };

      ws.onmessage = (event) => {
        if (!isPausedRef.current) {
          try {
            const rawText = event.data;

            if (rawText === "__PING__" || rawText.trim() === "") return;

            let logData = { level: "INFO", source: "SYSTEM", message: rawText, timestamp: getTimestamp() };

            if(rawText.includes(" | ")) {
                const parts = rawText.split(" | ");
                if(parts.length >= 4) {
                    logData = {
                        timestamp: parts[0].trim().length > 6 ? parts[0].trim() : getTimestamp(),
                        level: parts[1].replace(/[\[\]]/g, '').trim(),
                        source: parts[2].replace('@', '').trim(),
                        message: parts.slice(3).join(" | ").trim()
                    }
                }
            }

            setLogs(prev => {
              const newLog = { ...logData, id: Date.now() + Math.random() };
              const updated = [...prev, newLog];
              if (updated.length > 200) updated.shift(); // Increased to 200 for better history
              return updated;
            });
          } catch (e) {
              console.error("Log Parse Error:", e);
          }
        }
      };

      ws.onclose = () => {
        setConnectionStatus("RECONNECTING");
        reconnectTimer = setTimeout(connectWS, 3000);
      };

      ws.onerror = () => { ws.close(); }
    };

    connectWS();

    return () => {
      clearTimeout(reconnectTimer);
      if (ws) {
          ws.onclose = null;
          ws.close();
      }
    };
  }, []);

  useEffect(() => {
    if (!isPaused && scrollRef.current) {
      const { scrollHeight, clientHeight } = scrollRef.current;
      scrollRef.current.scrollTo({
          top: scrollHeight - clientHeight,
          behavior: "instant"
      });
    }
  }, [logs, isPaused]);

  const filteredLogs = logs.filter(log => {
    const matchesSearch = log.message.toLowerCase().includes(search.toLowerCase()) || log.source.toLowerCase().includes(search.toLowerCase());
    const matchesType = filter === 'ALL' || log.level === filter;
    return matchesSearch && matchesType;
  });

  const handleDownload = () => {
     if (!canDownload) {
         toast.error("You don't have permission to download this report.");
         return;
     }
     if (filteredLogs.length === 0) {
         toast.error("No logs to download!");
         return;
     }
     const element = document.createElement("a");
     const textData = filteredLogs.map(l => `[${l.timestamp}] [${l.level}] [${l.source}] ${l.message}`).join('\n');
     const file = new Blob([textData], {type: 'text/plain'});
     element.href = URL.createObjectURL(file);

     const filterName = filter !== 'ALL' ? `_${filter}` : '';
     element.download = `ServerDoctor_Telemetry${filterName}_${new Date().toISOString()}.log`;
     document.body.appendChild(element);
     element.click();
     document.body.removeChild(element);
     toast.success(`Downloaded ${filteredLogs.length} filtered logs successfully!`);
  };

  const handleClearScreen = () => {
      setLogs([{
          id: Date.now(), timestamp: getTimestamp(),
          level: "INFO", source: "SYSTEM",
          message: "Terminal screen cleared. (Note: Server Doctor retains secure historical logs on the server)."
      }]);
      toast.info("Screen cleared.");
  };

  return (
    <div className="space-y-6 h-[calc(100vh-140px)] flex flex-col transition-colors duration-500">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between flex-shrink-0 gap-4 transition-colors duration-500">
        <div className="flex items-center gap-4">
           <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
              <ScrollText className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> TELEMETRY STREAMS
           </h1>
           {connectionStatus === "CONNECTED" ? (
               <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border border-green-300 dark:border-green-500/20 text-[9px] uppercase tracking-widest gap-1 py-1 transition-colors duration-500 shadow-sm dark:shadow-none">
                   <Wifi className="h-3 w-3" /> Live
               </Badge>
           ) : (
               <Badge className="bg-amber-100 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/20 text-[9px] uppercase tracking-widest gap-1 py-1 animate-pulse transition-colors duration-500 shadow-sm dark:shadow-none">
                   <WifiOff className="h-3 w-3" /> Reconnecting...
               </Badge>
           )}
        </div>

        <div className="flex items-center gap-3 flex-wrap transition-colors duration-500">
           <div className="flex bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-800 rounded-lg p-1 transition-colors duration-500 shadow-sm dark:shadow-none">
              {['ALL', 'CRITICAL', 'WARNING', 'INFO', 'SUCCESS'].map(f => (
                 <button
                   key={f} onClick={() => setFilter(f)}
                   className={`px-3 py-1.5 rounded-md text-[9px] font-black uppercase transition-all duration-300 ${filter === f ? 'bg-cyan-600 text-white shadow-sm' : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'}`}
                 >
                    {f}
                 </button>
              ))}
           </div>

           <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500 dark:text-slate-400 transition-colors duration-500" />
              <input
                 className="h-9 w-48 md:w-64 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 rounded-md pl-9 pr-3 text-xs font-mono text-slate-900 dark:text-white outline-none focus:border-cyan-400 dark:focus:border-cyan-500 transition-colors duration-300 shadow-sm dark:shadow-none"
                 placeholder="Grep logs..."
                 value={search}
                 onChange={(e) => setSearch(e.target.value)}
              />
           </div>

           <Button
             variant={isPaused ? "destructive" : "outline"}
             onClick={() => setIsPaused(!isPaused)}
             className={`h-9 border gap-2 font-bold text-xs transition-all duration-300 shadow-sm dark:shadow-none ${isPaused ? 'bg-amber-50 dark:bg-amber-500/10 text-amber-600 dark:text-amber-500 border-amber-300 dark:border-amber-500/50' : 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 border-slate-300 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800'}`}
           >
              {isPaused ? <Play className="h-3.5 w-3.5 fill-current" /> : <Pause className="h-3.5 w-3.5 fill-current" />}
              {isPaused ? "RESUME" : "PAUSE"}
           </Button>

           <Button variant="outline" onClick={handleDownload} disabled={!canDownload} title={canDownload ? "Download current view" : "You don't have permission to download this report"} className="h-9 border-slate-300 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-50 dark:hover:bg-slate-800 transition-all duration-300 shadow-sm dark:shadow-none disabled:opacity-40 disabled:cursor-not-allowed">
              {canDownload ? <Download className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
           </Button>

           <Button variant="outline" onClick={handleClearScreen} title="Clear Terminal UI" className="h-9 border-slate-300 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-500 dark:text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-slate-800 transition-all duration-300 shadow-sm dark:shadow-none">
              <Eraser className="h-4 w-4" />
           </Button>
        </div>
      </div>

      <div className="flex-1 bg-white dark:bg-[#020617] border border-slate-300 dark:border-slate-800 rounded-2xl overflow-hidden shadow-md dark:shadow-2xl flex flex-col relative font-mono text-sm transition-colors duration-500">
         <div className="h-8 bg-slate-100 dark:bg-slate-900 border-b border-slate-300 dark:border-slate-800 flex items-center px-4 justify-between shadow-sm z-10 transition-colors duration-500">
            <div className="flex gap-2">
               <div className="h-2.5 w-2.5 rounded-full bg-red-400 dark:bg-red-500/50 transition-colors duration-500"></div>
               <div className="h-2.5 w-2.5 rounded-full bg-amber-400 dark:bg-yellow-500/50 transition-colors duration-500"></div>
               <div className="h-2.5 w-2.5 rounded-full bg-green-400 dark:bg-green-500/50 transition-colors duration-500"></div>
            </div>
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
               tail -f /var/log/server-doctor.log
            </span>
         </div>
         <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-1.5 custom-scrollbar transition-colors duration-500">
            {filteredLogs.length === 0 && (
               <div className="h-full flex flex-col items-center justify-center text-slate-400 dark:text-slate-600 italic space-y-2 transition-colors duration-500">
                   <Wifi className="h-8 w-8 opacity-20 mb-2" />
                   <p>Waiting for incoming telemetry matching your filter...</p>
               </div>
            )}

            {filteredLogs.map((log, i) => (
               // 🟢 TITANIUM FIX: Responsive Flexbox Grid to prevent text wrapping/breaking
               <div key={log.id || i} className="flex flex-col md:flex-row md:items-start gap-2 hover:bg-slate-50 dark:hover:bg-white/5 p-1 rounded px-2 group transition-colors duration-300">
                  <div className="flex items-center gap-4 shrink-0 w-full md:w-[320px]">
                      <span className="text-slate-400 dark:text-slate-600 w-6 text-right select-none opacity-50 transition-colors duration-500">{i+1}</span>
                      <span className="text-slate-500 min-w-[110px] select-none transition-colors duration-500">{log.timestamp}</span>
                      <span className={`w-20 font-bold text-center transition-colors duration-500 ${
                         log.level === 'CRITICAL' ? 'text-red-600 dark:text-red-500 dark:drop-shadow-[0_0_8px_rgba(239,68,68,0.8)]' :
                         log.level === 'WARNING' ? 'text-amber-600 dark:text-amber-500' :
                         log.level === 'SUCCESS' ? 'text-green-600 dark:text-green-500 dark:drop-shadow-[0_0_5px_rgba(34,197,94,0.5)]' :
                         log.level === 'INFO' ? 'text-cyan-600 dark:text-cyan-400' : 'text-slate-600 dark:text-slate-400'
                      }`}>
                          [{log.level}]
                      </span>
                  </div>
                  <div className="flex flex-col md:flex-row md:items-start gap-2 w-full pl-10 md:pl-0">
                      <span className="text-purple-600 dark:text-purple-400 shrink-0 font-bold min-w-[150px] transition-colors duration-500">@{log.source}</span>
                      <span className="text-slate-700 dark:text-slate-300 group-hover:text-slate-900 dark:group-hover:text-white break-words leading-relaxed flex-1 transition-colors duration-300">{log.message}</span>
                  </div>
               </div>
            ))}

            {isPaused && (
               <div className="absolute bottom-4 right-6 bg-amber-50 dark:bg-amber-500/20 border border-amber-200 dark:border-amber-500/50 text-amber-600 dark:text-amber-500 font-black tracking-widest uppercase text-[10px] px-4 py-1.5 rounded-full shadow-md dark:shadow-lg animate-pulse pointer-events-none transition-colors duration-500">
                 Stream Paused
               </div>
            )}
         </div>
      </div>
    </div>
  );
}
