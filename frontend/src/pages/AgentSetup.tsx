import { useEffect, useState } from "react";
import axios from "axios";
import { Terminal, Copy, CheckCircle2, Laptop, Monitor, Loader2, Signal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

export default function AgentSetup() {
  const [activeTab, setActiveTab] = useState("LINUX");
  const [isVerifying, setIsVerifying] = useState(false);
  const [connectionFound, setConnectionFound] = useState(false);
  const [copied, setCopied] = useState(false);

  const [baselineNodes, setBaselineNodes] = useState(0);

  // 🟢 DYNAMIC IP & SECURE TOKEN GENERATION
  const getDynamicHost = () => {
      if (typeof window !== "undefined") {
          return `${window.location.protocol}//${window.location.hostname}:8001`;
      }
      return "http://192.168.56.20:8001"; // Fallback
  };
  const API_BASE = getDynamicHost();
  const SECURE_TOKEN = "MASTER_DOCTOR_8899"; // Future-proof

  const fetchCurrentNodeCount = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/dashboard/summary`);
      return res.data.total_nodes || 0;
    } catch (e) {
      return 0;
    }
  };

  useEffect(() => {
    fetchCurrentNodeCount().then(count => setBaselineNodes(count));
  }, []);

  const commands: any = {
    LINUX: `curl -ksSL "${API_BASE}/api/v1/installers/install.sh?token=${SECURE_TOKEN}" | sudo bash`,
    WINDOWS: `Invoke-WebRequest -Uri "${API_BASE}/api/v1/installers/install.ps1" -OutFile "install.ps1"; .\\install.ps1`
  };

  const requirements: any = {
    LINUX: { arch: "x86_64 / ARM64", mem: "512MB RAM", port: "TCP 5000" },
    WINDOWS: { arch: "Windows Server 2016+", mem: "Python 3.10+", port: "TCP 5000" }
  };

  const handleCopy = () => {
    const textToCopy = commands[activeTab];
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(textToCopy);
    } else {
        let textArea = document.createElement("textarea");
        textArea.value = textToCopy;
        textArea.style.position = "fixed";
        textArea.style.left = "-999999px";
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        try { document.execCommand('copy'); } catch (err) {}
        textArea.remove();
    }
    setCopied(true);
    toast.success(`Secure ${activeTab} Deployment Command copied!`);
    setTimeout(() => setCopied(false), 2000);
  };

  const verifyConnection = async () => {
    setIsVerifying(true);
    setConnectionFound(false);

    try {
      await new Promise(resolve => setTimeout(resolve, 1500));
      const newCount = await fetchCurrentNodeCount();

      if (newCount > baselineNodes) {
        setConnectionFound(true);
        setBaselineNodes(newCount);
        toast.success("Handshake Successful! New Agent Secured.");
      } else if (newCount > 0 && baselineNodes === 0) {
        setConnectionFound(true);
        setBaselineNodes(newCount);
        toast.success("Handshake Successful! Agent is online.");
      } else {
        toast.error("Handshake Timeout: No telemetry received from target node");
      }
    } catch (e) {
      toast.error("Server Doctor communication error.");
    } finally {
      setIsVerifying(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto space-y-10 pt-6 pb-12 transition-colors duration-500">
      <div className="flex items-center gap-4">
          <div className="p-3 bg-cyan-50 dark:bg-cyan-500/10 rounded-xl border border-cyan-200 dark:border-cyan-500/20 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
             <Signal className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">Agent Deployment</h1>
            <p className="text-[10px] font-black text-slate-500 dark:text-slate-400 uppercase tracking-widest mt-1 italic transition-colors duration-500">Onboard new infrastructure nodes to the server-doctor cluster</p>
          </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-8 shadow-md dark:shadow-2xl relative overflow-hidden transition-colors duration-500">
            <div className="flex gap-2 mb-10 bg-slate-100 dark:bg-slate-950/50 p-1.5 rounded-2xl w-fit border border-slate-200 dark:border-white/5 transition-colors duration-500">
                {[
                  { id: "LINUX", icon: Laptop },
                  { id: "WINDOWS", icon: Monitor }
                ].map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => { setActiveTab(tab.id); setCopied(false); setConnectionFound(false); }}
                    className={`flex items-center gap-2 px-6 py-2.5 rounded-xl text-[10px] font-black tracking-widest transition-all duration-300 ${
                      activeTab === tab.id
                      ? 'bg-cyan-600 dark:bg-cyan-500 text-white shadow-md dark:shadow-[0_4px_14px_0_rgba(6,182,212,0.39)]'
                      : 'text-slate-500 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    <tab.icon className="h-3.5 w-3.5" /> {tab.id}
                  </button>
                ))}
            </div>

            <div className="space-y-6">
               <div className="flex justify-between items-center text-[10px] font-black uppercase text-slate-500 tracking-widest px-2 transition-colors duration-500">
                 <span>Installation Command</span>
                 <span className="text-cyan-600 dark:text-cyan-500 font-bold transition-colors duration-500">V3.5 SECURE</span>
               </div>

               <div className="relative group">
                 <div className="absolute -inset-1 bg-gradient-to-r from-cyan-400 to-blue-500 dark:from-cyan-500 dark:to-blue-600 rounded-2xl blur opacity-10 dark:opacity-20 transition duration-1000 group-hover:opacity-30 dark:group-hover:opacity-40"></div>
                 <div className="relative bg-slate-50 dark:bg-slate-950 rounded-2xl p-6 border border-slate-200 dark:border-white/10 flex items-center justify-between gap-4 font-mono text-sm transition-colors duration-500">
                     <code className="text-cyan-700 dark:text-cyan-400 break-all transition-colors duration-500">
                         {activeTab === "WINDOWS" ? "PS> " : "$ "}
                         {commands[activeTab]}
                     </code>
                     <Button onClick={handleCopy} className="bg-white dark:bg-white/5 hover:bg-slate-100 dark:hover:bg-white/10 text-slate-700 dark:text-white border border-slate-200 dark:border-white/10 rounded-xl px-4 shrink-0 transition-all duration-300 h-12 shadow-sm dark:shadow-none">
                       {copied ? <CheckCircle2 className="h-4 w-4 text-green-500 dark:text-green-400" /> : <Copy className="h-4 w-4" />}
                     </Button>
                 </div>
               </div>
            </div>

            <div className="grid grid-cols-3 gap-4 mt-12 pt-10 border-t border-slate-200 dark:border-white/5 transition-colors duration-500">
               <InfoTile label="Architecture" val={requirements[activeTab].arch} />
               <InfoTile label="Min Requirement" val={requirements[activeTab].mem} />
               <InfoTile label="Outbound Port" val={requirements[activeTab].port} />
            </div>
          </div>
        </div>

        <div className="space-y-6">
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-8 shadow-md dark:shadow-2xl h-full flex flex-col items-center justify-center text-center transition-colors duration-500">
             <div className="relative mb-8">
                <div className={`w-32 h-32 rounded-full border-4 flex items-center justify-center transition-all duration-1000 ${
                  connectionFound
                  ? 'border-green-500 bg-green-50 dark:bg-green-500/10 shadow-[0_0_20px_rgba(34,197,94,0.2)] dark:shadow-[0_0_30px_rgba(34,197,94,0.3)]'
                  : 'border-cyan-200 dark:border-cyan-500/20 border-t-cyan-500 dark:border-t-cyan-500 animate-spin shadow-[0_0_20px_rgba(6,182,212,0.1)] dark:shadow-[0_0_30px_rgba(6,182,212,0.1)]'
                }`}>
                   {!connectionFound && <div className="w-20 h-20 rounded-full border-2 border-cyan-500/20 dark:border-cyan-500/10 animate-pulse" />}
                   {connectionFound && <CheckCircle2 className="h-12 w-12 text-green-500" />}
                </div>
             </div>
             <h3 className="text-lg font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">
                {connectionFound ? "Node Secured" : "Server Doctor Listening..."}
             </h3>
             <p className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mt-2 leading-relaxed px-4 transition-colors duration-500">
                {connectionFound ? "Handshake complete. Agent is streaming." : "Waiting for handshake from new agent."}
                <br/>Target: <span className="text-cyan-600 dark:text-cyan-400 font-mono transition-colors duration-500">{window.location.hostname}:8001</span>
             </p>
             <Button onClick={verifyConnection} disabled={isVerifying} className="mt-10 w-full bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-white/10 hover:bg-slate-200 dark:hover:bg-slate-800 text-[10px] font-black uppercase tracking-widest h-14 rounded-2xl transition-all duration-300 group shadow-sm dark:shadow-none">
                {isVerifying ? <Loader2 className="h-4 w-4 animate-spin mr-2 text-cyan-600 dark:text-cyan-500" /> : <Signal className="h-4 w-4 mr-2 group-hover:text-cyan-500 dark:group-hover:text-cyan-400 text-slate-500" />}
                <span className="text-slate-700 dark:text-white transition-colors duration-500">Verify Connection</span>
             </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

function InfoTile({ label, val }: any) {
  return (
    <div className="space-y-1.5">
       <p className="text-[8px] font-black text-slate-500 dark:text-slate-600 uppercase tracking-[0.2em] transition-colors duration-500">{label}</p>
       <p className="text-[11px] font-bold text-slate-800 dark:text-slate-300 uppercase italic tracking-wider transition-colors duration-500">{val}</p>
    </div>
  );
}
