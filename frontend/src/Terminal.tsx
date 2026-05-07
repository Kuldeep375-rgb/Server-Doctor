import { useState, useEffect, useRef } from "react";
import { Terminal as TerminalIcon, Play, Save, Trash2, Cpu, Zap, ChevronRight, Copy, CheckCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";

export default function TerminalPage() {
  const [history, setHistory] = useState([
    { type: 'system', text: 'Server Doctor Secure Shell v1.0.2 initialized...' },
    { type: 'system', text: 'Connected to PROD-WEB-01 via encrypted tunnel.' },
    { type: 'system', text: 'Type "help" for available commands.' }
  ]);
  const [input, setInput] = useState("");
  const [target, setTarget] = useState("PROD-WEB-01");
  const scrollRef = useRef<HTMLDivElement>(null);

  // Auto-scroll terminal to bottom
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [history]);

  const executeCommand = (cmd: string) => {
    if (!cmd.trim()) return;
    
    setHistory(prev => [...prev, { type: 'user', text: `root@${target.toLowerCase()}:~# ${cmd}` }]);
    
    // Fake command execution logic
    setTimeout(() => {
      let response = { type: 'system', text: `> Executing script: ${cmd}... success.` };
      if (cmd === 'help') response.text = "Available commands: apt-get, systemctl, rm, df, docker, clear";
      if (cmd === 'clear') { setHistory([]); return; }
      
      setHistory(prev => [...prev, response]);
    }, 500);
    
    setInput("");
  };

  const runMacro = (name: string, cmd: string) => {
    toast.info(`Executing Macro: ${name}`);
    executeCommand(cmd);
  };

  return (
    <div className="space-y-6 pb-10">
      {/* HEADER */}
      <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center gap-4 bg-[#0B1120] border border-white/5 p-6 rounded-3xl">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-cyan-500/10 rounded-2xl border border-cyan-500/20">
            <TerminalIcon className="h-6 w-6 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-white italic uppercase tracking-tighter">Command Center</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-widest mt-1">Direct Root Access Terminal & Script Execution</p>
          </div>
        </div>
        
        <div className="flex items-center gap-4 bg-black/40 p-2 rounded-2xl border border-white/5">
          <span className="text-[10px] font-black text-slate-500 uppercase ml-3">Target:</span>
          <select 
            value={target} 
            onChange={(e) => setTarget(e.target.value)}
            className="bg-transparent text-cyan-400 font-black text-xs outline-none border-none cursor-pointer px-2"
          >
            <option value="PROD-WEB-01">PROD-WEB-01 (56.10)</option>
            <option value="PROD-DB-01">PROD-DB-01 (56.12)</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6 h-[600px]">
        {/* MAIN TERMINAL WINDOW */}
        <div className="lg:col-span-3 bg-[#020617] border border-white/5 rounded-[2.5rem] flex flex-col overflow-hidden shadow-2xl relative">
          <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-cyan-500/50 to-transparent"></div>
          
          {/* TERMINAL HEADER */}
          <div className="px-6 py-3 border-b border-white/5 flex justify-between items-center bg-white/[0.02]">
             <div className="flex gap-1.5">
                <div className="h-2.5 w-2.5 rounded-full bg-red-500/50"></div>
                <div className="h-2.5 w-2.5 rounded-full bg-orange-500/50"></div>
                <div className="h-2.5 w-2.5 rounded-full bg-green-500/50"></div>
             </div>
             <div className="flex gap-4">
                <button onClick={() => setHistory([])} className="text-slate-500 hover:text-white transition-colors" title="Clear Console">
                   <Trash2 className="h-3.5 w-3.5" />
                </button>
                <button className="text-slate-500 hover:text-white transition-colors" title="Download Log">
                   <Save className="h-3.5 w-3.5" />
                </button>
             </div>
          </div>

          {/* TERMINAL BODY */}
          <div ref={scrollRef} className="flex-1 p-8 overflow-y-auto font-mono text-xs space-y-2 custom-scrollbar">
            {history.map((line, i) => (
              <div key={i} className={`${line.type === 'user' ? 'text-white font-bold' : line.type === 'error' ? 'text-red-400' : 'text-green-500'}`}>
                {line.text}
              </div>
            ))}
            <div className="flex items-center gap-2">
              <span className="text-cyan-400 font-bold">root@${target.toLowerCase()}:~#</span>
              <input 
                autoFocus
                className="flex-1 bg-transparent border-none outline-none text-white font-bold caret-cyan-500"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && executeCommand(input)}
              />
            </div>
          </div>
        </div>

        {/* QUICK MACROS SIDEBAR */}
        <div className="lg:col-span-1 space-y-4">
           <div className="bg-[#0B1120] border border-white/5 rounded-[2rem] p-6 h-full flex flex-col">
              <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-6 flex items-center gap-2">
                <Zap className="h-3 w-3 text-cyan-400" /> Quick Macros
              </h3>
              
              <div className="space-y-3 flex-1 overflow-y-auto pr-1">
                <MacroButton 
                  title="Update System" 
                  cmd="apt-get update && apt-get upgrade -y" 
                  onClick={() => runMacro("System Update", "apt-get update && apt-get upgrade -y")} 
                />
                <MacroButton 
                  title="Restart Nginx" 
                  cmd="systemctl restart nginx" 
                  onClick={() => runMacro("Nginx Restart", "systemctl restart nginx")} 
                />
                <MacroButton 
                  title="Clear Temp Files" 
                  cmd="rm -rf /tmp/*" 
                  onClick={() => runMacro("Cleanup", "rm -rf /tmp/*")} 
                />
                <MacroButton 
                  title="Docker Prune" 
                  cmd="docker system prune -f" 
                  onClick={() => runMacro("Docker Cleanup", "docker system prune -f")} 
                />
                <MacroButton 
                  title="Check Disk Usage" 
                  cmd="df -h" 
                  onClick={() => runMacro("Disk Check", "df -h")} 
                />
              </div>

              <button className="mt-6 w-full py-4 rounded-2xl border border-dashed border-white/10 text-slate-600 text-[9px] font-black uppercase tracking-widest hover:border-cyan-500/50 hover:text-cyan-400 transition-all flex items-center justify-center gap-2">
                 <Plus className="h-3 w-3" /> Save New Macro
              </button>
           </div>
        </div>
      </div>
    </div>
  );
}

function MacroButton({ title, cmd, onClick }: any) {
  return (
    <button 
      onClick={onClick}
      className="w-full p-4 bg-white/[0.02] border border-white/5 rounded-2xl text-left hover:bg-white/5 hover:border-cyan-500/30 transition-all group"
    >
      <div className="flex justify-between items-center mb-1">
        <span className="text-[10px] font-black text-white uppercase tracking-tighter">{title}</span>
        <Play className="h-3 w-3 text-slate-600 group-hover:text-cyan-400 transition-colors" />
      </div>
      <code className="text-[8px] text-slate-500 font-mono truncate block">{cmd}</code>
    </button>
  );
}

function Plus(props: any) {
  return (
    <svg {...props} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12h14"/><path d="M12 5v14"/></svg>
  );
}
