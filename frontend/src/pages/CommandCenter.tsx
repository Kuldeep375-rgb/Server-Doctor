import { useState, useRef, useEffect } from "react";
import { Terminal, Play, Save, Code, Trash2, Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { toast } from "sonner";
import axios from "axios";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

const DEFAULT_MACROS = [
  { title: "Update System", cmd: "apt-get update -y" },
  { title: "Restart Nginx", cmd: "systemctl restart nginx" },
  { title: "Clear Temp Files", cmd: "rm -rf /tmp/*" },
  { title: "Docker Prune", cmd: "docker system prune -f" },
  { title: "Check Disk Usage", cmd: "df -h" },
  { title: "Check Memory", cmd: "free -m" }
];

export default function CommandCenter() {
  const [activeNode, setActiveNode] = useState("ALL");
  const [availableNodes, setAvailableNodes] = useState<any[]>([]);
  const [macros, setMacros] = useState<any[]>(DEFAULT_MACROS);
  const [history, setHistory] = useState([
    { type: 'system', content: 'Server Doctor Secure Shell v2.0 Enterprise initialized...' },
    { type: 'system', content: 'Stateless Command Engine Ready. Zero-Load Architecture Active.' },
    { type: 'system', content: `Type "clear" to clear screen. Target: ${activeNode}` },
  ]);
  const [input, setInput] = useState("");
  const [isExecuting, setIsExecuting] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const savedMacros = localStorage.getItem("serverDoctorMacros");
    if (savedMacros) setMacros(JSON.parse(savedMacros));

    const fetchNodes = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/terminal/nodes`);
        setAvailableNodes(res.data);
      } catch (error) { console.error("Error fetching nodes"); }
    };
    fetchNodes();
    const interval = setInterval(fetchNodes, 10000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [history]);

  const executeCommand = async (cmdToRun: string) => {
    if (!cmdToRun.trim() || isExecuting) return;
    const cmd = cmdToRun.trim();
    setHistory(prev => [...prev, { type: 'user', content: cmd }]);
    setInput("");

    if (cmd.toLowerCase() === 'clear') {
        setHistory([]); return;
    }

    setIsExecuting(true);
    try {
        const res = await axios.post(`${API_BASE}/api/v1/terminal/run`, { node_id: activeNode, command: cmd });
        if (res.data.status === "error") {
            setHistory(prev => [...prev, { type: 'error', content: res.data.output }]);
            toast.error("Execution Blocked / Failed");
        } else {
            setHistory(prev => [...prev, { type: 'system', content: res.data.output }]);
        }
    } catch (error) {
        setHistory(prev => [...prev, { type: 'error', content: "API Connection Error: Masterbrain is unreachable." }]);
    } finally { setIsExecuting(false); }
  };

  const runMacro = (macroName: string, cmd: string) => {
    toast.info(`Triggering Macro: ${macroName}...`);
    executeCommand(cmd);
  };

  const handleSaveMacro = () => {
      if (macros.length >= 15) {
          toast.error("Maximum 15 macros allowed. Please delete an old one first.");
          return;
      }
      const title = prompt("Enter Macro Name (e.g., Check Logs):");
      if (!title) return;
      const cmd = prompt("Enter Command (e.g., tail -n 50 /var/log/syslog):");
      if (!cmd) return;

      const newMacros = [...macros, { title, cmd }];
      setMacros(newMacros);
      localStorage.setItem("serverDoctorMacros", JSON.stringify(newMacros));
      toast.success("Macro Saved Successfully!");
  };

  const handleDeleteMacro = (index: number) => {
      if(!confirm("Are you sure you want to delete this macro?")) return;
      const newMacros = macros.filter((_, i) => i !== index);
      setMacros(newMacros);
      localStorage.setItem("serverDoctorMacros", JSON.stringify(newMacros));
      toast.success("Macro Deleted!");
  };

  const handleEditMacro = (index: number) => {
      const current = macros[index];
      const newTitle = prompt("Edit Macro Name:", current.title);
      if (!newTitle) return;
      const newCmd = prompt("Edit Command:", current.cmd);
      if (!newCmd) return;

      const newMacros = [...macros];
      newMacros[index] = { title: newTitle, cmd: newCmd };
      setMacros(newMacros);
      localStorage.setItem("serverDoctorMacros", JSON.stringify(newMacros));
      toast.success("Macro Updated!");
  };

  return (
    <div className="space-y-4 h-[calc(100vh-90px)] flex flex-col transition-colors duration-500">
      <div className="flex items-center justify-between shrink-0 transition-colors duration-500">
        <div>
           <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase flex items-center gap-3 transition-colors duration-500">
              <Terminal className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> Command Center
           </h1>
           <p className="text-slate-500 mt-1 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Direct root access terminal & script execution.</p>
        </div>

        <div className="flex items-center gap-4">
           <div className="flex items-center gap-2 bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-800 rounded-lg p-1 px-3 transition-colors duration-500 shadow-sm dark:shadow-none">
              <span className="text-[10px] text-slate-500 font-bold uppercase transition-colors duration-500">Target:</span>
              <Select value={activeNode} onValueChange={(v) => { setActiveNode(v); setHistory(prev => [...prev, { type: 'system', content: `\n> Switched target to: ${v}` }]); }}>
                <SelectTrigger className="w-[200px] h-8 bg-transparent border-none text-cyan-700 dark:text-cyan-400 font-mono text-xs focus:ring-0 transition-colors duration-500">
                  <SelectValue placeholder="Select Node" />
                </SelectTrigger>
                <SelectContent className="bg-white dark:bg-[#0B1120] border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-300 transition-colors duration-500">
                  <SelectItem value="ALL" className="font-bold text-cyan-600 dark:text-cyan-400 transition-colors duration-500">ALL (Fleet-Wide Execution)</SelectItem>
                  {availableNodes.map(node => (
                      <SelectItem key={node.id} value={node.id} className="transition-colors duration-500">{node.hostname} ({node.ip})</SelectItem>
                  ))}
                </SelectContent>
              </Select>
           </div>
        </div>
      </div>

      <div className="flex-1 grid grid-cols-1 lg:grid-cols-5 gap-4 min-h-0">
         {/* TERMINAL UI: ALWAYS DARK THEMED FOR AUTHENTICITY */}
         <div className="lg:col-span-4 bg-[#0a0a0a] border border-slate-300 dark:border-slate-800 rounded-2xl flex flex-col shadow-lg dark:shadow-[0_0_40px_rgba(0,0,0,0.8)] overflow-hidden font-mono text-sm relative group transition-all duration-500">
            <div className="absolute top-0 left-0 w-full h-32 bg-gradient-to-b from-white/[0.02] to-transparent pointer-events-none"></div>
            <div className="flex-1 overflow-y-auto p-6 space-y-2 text-slate-300 custom-scrollbar" onClick={() => document.getElementById('term-input')?.focus()}>
               {history.map((line, i) => (
                  <div key={i} className={`whitespace-pre-wrap ${line.type === 'user' ? 'text-white font-bold' : line.type === 'error' ? 'text-red-500 font-bold' : 'text-green-400'}`}>
                     {line.type === 'user' ? <span className="text-cyan-500 mr-2">root@{activeNode === 'ALL' ? 'fleet' : activeNode.toLowerCase()}:~#</span> : ''}
                     {line.content}
                  </div>
               ))}
               {isExecuting && <div className="text-cyan-500/80 animate-pulse mt-2">Executing remotely... Please wait.</div>}
               <div ref={endRef}></div>
            </div>

            <div className={`p-4 bg-black/60 border-t border-slate-800 flex items-center gap-2 ${isExecuting ? 'opacity-50 pointer-events-none' : ''}`}>
               <span className="text-cyan-500 font-bold select-none">root@{activeNode === 'ALL' ? 'fleet' : activeNode.toLowerCase()}:~#</span>
               <form onSubmit={(e) => { e.preventDefault(); executeCommand(input); }} className="flex-1">
                  <input
                     id="term-input" autoFocus type="text" value={input}
                     onChange={(e) => setInput(e.target.value)} disabled={isExecuting}
                     className="w-full bg-transparent border-none outline-none text-white placeholder:text-slate-600 caret-green-500 disabled:bg-transparent"
                     placeholder={isExecuting ? "Waiting for response..." : "Enter command..."}
                  />
               </form>
            </div>
         </div>

         {/* MACROS UI: Adapts to Theme */}
         <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-4 flex flex-col shadow-md dark:shadow-2xl overflow-hidden transition-colors duration-500">
            <h3 className="text-xs font-black text-slate-500 dark:text-slate-400 uppercase tracking-widest mb-4 flex items-center justify-between shrink-0 transition-colors duration-500">
               <div className="flex items-center gap-2"><Code className="h-4 w-4" /> Quick Macros</div>
               <span className="text-[10px] text-slate-400 dark:text-slate-600 font-mono transition-colors duration-500">({macros.length}/15)</span>
            </h3>

            <div className="space-y-2 overflow-y-auto flex-1 pr-1 custom-scrollbar min-h-0">
               {macros.map((m, i) => (
                   <MacroCard
                      key={i}
                      title={m.title}
                      cmd={m.cmd}
                      onClick={() => runMacro(m.title, m.cmd)}
                      onEdit={() => handleEditMacro(i)}
                      onDelete={() => handleDeleteMacro(i)}
                      disabled={isExecuting}
                   />
               ))}
            </div>

            <Button onClick={handleSaveMacro} variant="outline" disabled={isExecuting} className="mt-4 shrink-0 border-dashed border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-500 bg-slate-50 dark:bg-transparent hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/5 uppercase text-[10px] font-bold transition-all duration-300 shadow-sm dark:shadow-none">
               <Save className="h-3.5 w-3.5 mr-2" /> Save New Macro
            </Button>
         </div>
      </div>
    </div>
  );
}

function MacroCard({ title, cmd, onClick, onEdit, onDelete, disabled }: any) {
   return (
      <div className={`group p-2.5 rounded-xl border transition-all duration-300 shadow-sm dark:shadow-none ${disabled ? 'opacity-50 pointer-events-none' : 'border-slate-200 dark:border-white/5 bg-slate-50 dark:bg-slate-900/50 hover:bg-cyan-50 dark:hover:bg-cyan-500/10 hover:border-cyan-300 dark:hover:border-cyan-500/30'}`}>
         <div className="flex justify-between items-center mb-1">
            <span onClick={onClick} className="text-[10px] font-bold text-slate-700 dark:text-slate-300 group-hover:text-slate-900 dark:group-hover:text-white cursor-pointer flex-1 truncate pr-2 transition-colors duration-300">{title}</span>
            <div className="flex gap-1.5 opacity-0 group-hover:opacity-100 transition-opacity">
               <button onClick={onEdit} className="text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 transition-colors duration-300"><Pencil className="h-3 w-3" /></button>
               <button onClick={onDelete} className="text-slate-400 dark:text-slate-500 hover:text-red-600 dark:hover:text-red-400 transition-colors duration-300"><Trash2 className="h-3 w-3" /></button>
               <button onClick={onClick} className="text-slate-400 dark:text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 ml-1 transition-colors duration-300"><Play className="h-3 w-3" /></button>
            </div>
         </div>
         <div onClick={onClick} className="text-[9px] text-slate-500 dark:text-slate-600 font-mono truncate cursor-pointer transition-colors duration-500">{cmd}</div>
      </div>
   )
}
