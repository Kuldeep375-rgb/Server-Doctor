import { useState } from "react";
import { Book, Code, Terminal, AlertCircle, ChevronLeft, Search, FileText, ExternalLink, Zap, Shield } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

// 🔥 MOCK DOCUMENTATION DATA
const docsData: any = {
  "getting-started": {
    title: "Getting Started",
    icon: <Book className="h-6 w-6 text-cyan-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-400">Welcome to Server Doctor. Follow these steps to deploy your first agent node.</p>
        
        <div className="space-y-2">
            <h3 className="text-white font-bold text-sm uppercase">1. Install Agent</h3>
            <div className="bg-black/50 border border-white/10 p-4 rounded-xl font-mono text-xs text-green-400">
                curl -sL https://install.serverdoctor.io/agent | sudo bash
            </div>
        </div>

        <div className="space-y-2">
            <h3 className="text-white font-bold text-sm uppercase">2. Verify Connection</h3>
            <p className="text-slate-500 text-xs">Run the following command to check if the agent is talking to the orchestrator:</p>
            <div className="bg-black/50 border border-white/10 p-4 rounded-xl font-mono text-xs text-slate-300">
                systemctl status server-doctor-agent
            </div>
        </div>
      </div>
    )
  },
  "auto-healing": {
    title: "Auto-Healing Guide",
    icon: <Zap className="h-6 w-6 text-purple-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-400">Configure the neural engine to automatically restart services upon failure.</p>
        
        <div className="p-4 bg-purple-500/10 border border-purple-500/20 rounded-xl flex items-start gap-3">
            <Shield className="h-5 w-5 text-purple-400 mt-1" />
            <div>
                <div className="text-sm font-bold text-purple-400 uppercase">Pro Feature</div>
                <div className="text-xs text-slate-400">Auto-healing requires an Enterprise License key.</div>
            </div>
        </div>

        <div className="space-y-2">
            <h3 className="text-white font-bold text-sm uppercase">Configuration Syntax</h3>
            <div className="bg-black/50 border border-white/10 p-4 rounded-xl font-mono text-xs text-blue-300">
                {`{
  "service": "nginx",
  "trigger": "cpu > 90%",
  "action": "restart",
  "cooldown": "5m"
}`}
            </div>
        </div>
      </div>
    )
  },
  "api-reference": {
    title: "API Reference",
    icon: <Code className="h-6 w-6 text-blue-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-400">Integrate Server Doctor with your external tools using our REST API.</p>
        
        <div className="space-y-4">
            <Endpoint method="GET" path="/api/v1/nodes" desc="List all active infrastructure nodes." />
            <Endpoint method="POST" path="/api/v1/heal/{id}" desc="Trigger a manual healing event." />
            <Endpoint method="GET" path="/api/v1/metrics/live" desc="Stream real-time telemetry data." />
        </div>
      </div>
    )
  },
  "troubleshooting": {
    title: "Troubleshooting",
    icon: <AlertCircle className="h-6 w-6 text-orange-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-400">Common error codes and their solutions.</p>
        
        <div className="space-y-3">
            <ErrorRow code="ERR_CONN_REFUSED" fix="Check if Port 5000 is open on the firewall." />
            <ErrorRow code="AUTH_INVALID_KEY" fix="Renew your license in the Compliance tab." />
            <ErrorRow code="AGENT_TIMEOUT" fix="Verify network connectivity on the target node." />
        </div>
      </div>
    )
  }
};

export default function Help() {
  const [activeGuide, setActiveGuide] = useState<string | null>(null);

  return (
    <div className="space-y-6 pb-10">
      
      {/* HEADER WITH BACK BUTTON LOGIC */}
      <div className="flex justify-between items-center bg-[#0B1120] border border-white/5 p-6 rounded-3xl">
        <div className="flex items-center gap-4">
           {activeGuide ? (
              <Button onClick={() => setActiveGuide(null)} variant="ghost" className="h-10 w-10 p-0 rounded-full hover:bg-white/10">
                 <ChevronLeft className="h-6 w-6 text-white" />
              </Button>
           ) : (
              <div className="p-3 bg-cyan-500/10 rounded-2xl border border-cyan-500/20 text-cyan-400">
                 <FileText className="h-6 w-6" />
              </div>
           )}
           <div>
              <h1 className="text-3xl font-black text-white italic uppercase tracking-tighter">
                 {activeGuide ? docsData[activeGuide].title : "Documentation Center"}
              </h1>
              <p className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mt-1">
                 {activeGuide ? "Knowledge Base Article" : "Guides, References & Support"}
              </p>
           </div>
        </div>

        {!activeGuide && (
            <div className="relative w-64 hidden md:block">
               <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
               <input className="w-full bg-slate-900/50 border border-white/10 rounded-xl pl-10 pr-4 py-2 text-xs text-white outline-none focus:border-cyan-500/50 transition-all" placeholder="Search docs..." />
            </div>
        )}
      </div>

      {/* CONDITIONAL RENDERING: GRID vs ARTICLE */}
      {!activeGuide ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
           <DocCard 
             id="getting-started" 
             title="Getting Started" 
             desc="Install agents and connect your first node." 
             icon={<Book className="h-6 w-6 text-cyan-400" />} 
             onClick={() => setActiveGuide("getting-started")}
           />
           <DocCard 
             id="auto-healing" 
             title="Auto-Healing Guide" 
             desc="Configure rules for automatic service recovery." 
             icon={<Zap className="h-6 w-6 text-purple-400" />} 
             onClick={() => setActiveGuide("auto-healing")}
           />
           <DocCard 
             id="api-reference" 
             title="API Reference" 
             desc="Connect external tools via Server Doctor API." 
             icon={<Code className="h-6 w-6 text-blue-400" />} 
             onClick={() => setActiveGuide("api-reference")}
           />
           <DocCard 
             id="troubleshooting" 
             title="Troubleshooting" 
             desc="Common error codes and solutions." 
             icon={<AlertCircle className="h-6 w-6 text-orange-400" />} 
             onClick={() => setActiveGuide("troubleshooting")}
           />
        </div>
      ) : (
        /* ARTICLE VIEW */
        <div className="bg-[#0B1120] border border-white/5 rounded-[2.5rem] p-8 min-h-[500px] animate-in fade-in slide-in-from-bottom-4 duration-300">
           <div className="max-w-3xl">
              {docsData[activeGuide].content}
           </div>
           
           <div className="mt-12 pt-8 border-t border-white/5 flex gap-4">
              <Button variant="outline" className="border-white/10 hover:bg-white/5 text-slate-400 uppercase text-[10px] font-black tracking-widest">
                 <ExternalLink className="h-3 w-3 mr-2" /> Open in New Tab
              </Button>
              <Button onClick={() => setActiveGuide(null)} className="bg-cyan-600 hover:bg-cyan-500 text-white uppercase text-[10px] font-black tracking-widest">
                 Back to Menu
              </Button>
           </div>
        </div>
      )}

    </div>
  );
}

// --- SUB COMPONENTS ---

function DocCard({ title, desc, icon, onClick }: any) {
    return (
        <div 
          onClick={onClick}
          className="bg-[#0B1120] border border-white/5 p-8 rounded-[2rem] hover:bg-white/[0.02] hover:border-cyan-500/30 transition-all cursor-pointer group relative overflow-hidden"
        >
            <div className="absolute top-0 right-0 p-8 opacity-5 group-hover:scale-110 transition-transform duration-500">
                {icon}
            </div>
            <div className="p-4 bg-slate-900/50 rounded-2xl w-fit mb-6 border border-white/5 group-hover:border-cyan-500/20 transition-colors">
                {icon}
            </div>
            <h3 className="text-xl font-black text-white uppercase italic tracking-tighter mb-2 group-hover:text-cyan-400 transition-colors">{title}</h3>
            <p className="text-xs text-slate-500 font-medium leading-relaxed max-w-xs">{desc}</p>
        </div>
    )
}

function Endpoint({ method, path, desc }: any) {
    const colors: any = { GET: "text-blue-400", POST: "text-green-400", DELETE: "text-red-400" };
    return (
        <div className="p-4 bg-black/40 border border-white/5 rounded-xl font-mono text-xs flex flex-col md:flex-row md:items-center gap-4">
            <span className={`font-black ${colors[method]}`}>{method}</span>
            <span className="text-white bg-white/10 px-2 py-0.5 rounded">{path}</span>
            <span className="text-slate-500 md:ml-auto">// {desc}</span>
        </div>
    )
}

function ErrorRow({ code, fix }: any) {
    return (
        <div className="p-4 bg-red-500/5 border border-red-500/10 rounded-xl flex justify-between items-center">
            <span className="font-black text-red-400 text-xs">{code}</span>
            <span className="text-slate-400 text-xs">{fix}</span>
        </div>
    )
}
