import { useState } from "react";
import { Book, Code, AlertCircle, ChevronLeft, Search, FileText, Zap } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

// Documentation content — every endpoint named below is a real route in the backend.
const docsData: any = {
  "getting-started": {
    title: "Getting Started",
    icon: <Book className="h-6 w-6 text-cyan-700 dark:text-cyan-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-600 dark:text-slate-400">Welcome to Server Doctor. Follow these steps to deploy your first agent node.</p>
        
        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">1. Install Agent</h3>
            <p className="text-slate-600 text-xs">Open Agent Setup in the sidebar. It generates the install command for your backend, with the installer token already included. Run it on the target node:</p>
            <div className="bg-slate-900 dark:bg-black/50 border border-slate-200 dark:border-white/10 p-4 rounded-xl font-mono text-xs text-green-400">
                curl -ksSL "http://&lt;backend-host&gt;:&lt;backend-port&gt;/api/v1/installers/install.sh?token=&lt;installer-token&gt;" | sudo bash
            </div>
            <p className="text-slate-600 text-xs">For Windows, Agent Setup shows the matching PowerShell command. A one-time enrollment code can be generated on the same page and appended as ?code=CODE; it expires in 10 minutes.</p>
        </div>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">2. Verify Connection</h3>
            <p className="text-slate-600 text-xs">Run the following command to check if the agent is talking to the orchestrator:</p>
            <div className="bg-slate-900 dark:bg-black/50 border border-slate-200 dark:border-white/10 p-4 rounded-xl font-mono text-xs text-slate-300">
                systemctl status server-doctor-agent
            </div>
            <p className="text-slate-600 text-xs">Then use Verify Connection on the Agent Setup page. A new node appears in Infrastructure Assets once its first heartbeat arrives (every 15 seconds).</p>
        </div>
      </div>
    )
  },
  "auto-healing": {
    title: "Auto-Healing Guide",
    icon: <Zap className="h-6 w-6 text-purple-700 dark:text-purple-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-600 dark:text-slate-400">Configure the watchdog to automatically restart services upon failure.</p>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">Resource Alert Rules (Settings)</h3>
            <p className="text-slate-600 text-xs">Each rule watches one metric on one node (or all nodes) and alerts on a channel you configured under Integrations. A rule has:</p>
            <div className="bg-slate-900 dark:bg-black/50 border border-slate-200 dark:border-white/10 p-4 rounded-xl font-mono text-xs text-blue-300">
                {`{
  "node_id": "GLOBAL",
  "metric": "CPU",
  "warning_threshold": 75,
  "threshold": 90,
  "duration": 1,
  "channel": "TELEGRAM"
}`}
            </div>
            <p className="text-slate-600 text-xs">The alert fires only if the metric stays above the threshold for the full sustained duration (minutes), so short spikes are ignored.</p>
        </div>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">Auto-Heal Policies (Auto-Healing page)</h3>
            <p className="text-slate-600 text-xs">Add a global fleet policy for a service (for example nginx) with a maximum restart count. When the watchdog sees the service crash, it restarts it up to that many times and records the incident.</p>
        </div>
      </div>
    )
  },
  "api-reference": {
    title: "API Reference",
    icon: <Code className="h-6 w-6 text-blue-700 dark:text-blue-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-600 dark:text-slate-400">Integrate Server Doctor with your external tools using our REST API. All endpoints require a Bearer token from POST /api/v1/auth/login, sent as an Authorization header.</p>
        
        <div className="space-y-4">
            <Endpoint method="POST" path="/api/v1/auth/login" desc="Log in and receive a Bearer token." />
            <Endpoint method="GET" path="/api/v1/nodes" desc="List all active infrastructure nodes." />
            <Endpoint method="GET" path="/api/v1/dashboard/summary" desc="Fleet summary: counts and average CPU, RAM and disk." />
            <Endpoint method="GET" path="/api/v1/watchdog/resource-rules" desc="List resource alert rules." />
            <Endpoint method="POST" path="/api/v1/watchdog/deploy-global" desc="Deploy an auto-heal policy to all nodes." />
            <Endpoint method="GET" path="/api/v1/audit/logs" desc="List incident and audit log entries." />
            <Endpoint method="GET" path="/api/v1/analytics/fleet-risk" desc="Disk capacity risk forecast." />
            <Endpoint method="WS" path="/api/v1/watchdog/telemetry/stream" desc="Live telemetry stream (WebSocket)." />
            <Endpoint method="GET" path="/api/v1/maintenance" desc="List maintenance windows." />
            <Endpoint method="POST" path="/api/v1/maintenance" desc="Create a maintenance window (fleet, node or tag scope)." />
            <Endpoint method="POST" path="/api/v1/maintenance/{id}/end" desc="End a maintenance window early (break-glass, audit-logged)." />
            <Endpoint method="GET" path="/api/v1/backup" desc="List database backups (whole database file, retention 7)." />
            <Endpoint method="POST" path="/api/v1/backup" desc="Create a verified on-demand backup." />
            <Endpoint method="POST" path="/api/v1/backup/{id}/restore" desc="Restore a backup after verification (keeps a pre-restore copy)." />
            <Endpoint method="GET" path="/api/v1/updates/status" desc="Staged agent updates + master self-update position." />
            <Endpoint method="POST" path="/api/v1/updates/agent/stage" desc="Stage the current agent templates (checksummed + snapshotted)." />
            <Endpoint method="POST" path="/api/v1/updates/agent/{id}/apply" desc="Queue a staged agent update to one node or the fleet." />
            <Endpoint method="POST" path="/api/v1/updates/agent/{id}/verify" desc="Confirm every queued agent actually applied the update." />
            <Endpoint method="POST" path="/api/v1/updates/agent/{id}/rollback" desc="Restore the previous staged version and re-queue the upgrade." />
            <Endpoint method="GET" path="/api/v1/watchdog/v2/status" desc="Watchdog v2: active halts, recent restarts, backoff schedule." />
            <Endpoint method="POST" path="/api/v1/watchdog/v2/halts/{node_id}/{service}/resume" desc="Resume auto-heal after a flap halt." />
            <Endpoint method="POST" path="/api/v1/watchdog/v2/service-restart" desc="Master-issued restart with backoff, disk and maintenance guards." />
        </div>
      </div>
    )
  },
  "setup-backups": {
    title: "Backups & Updates",
    icon: <Book className="h-6 w-6 text-green-700 dark:text-green-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-600 dark:text-slate-400">Backups and updates are all on real endpoints — nothing here is a placeholder.</p>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">Backups</h3>
            <p className="text-slate-600 text-xs">Backups &amp; Updates lists every database backup. A backup holds the whole database file, including the licence vault and the users table, and is verified (integrity check + expected tables + at least one user) before it is listed. The newest 7 backups are kept. A restore verifies the backup first and keeps the pre-restore database as a safety copy. A daily scheduled backup can be enabled on the same page.</p>
        </div>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">Staged agent updates</h3>
            <p className="text-slate-600 text-xs">Stage the current agent templates (they are checksummed and snapshotted), apply the staged update to one node or the fleet, then Verify: the update is only marked applied when every queued agent reports back. Roll back restores the previous version&apos;s templates and re-queues the upgrade. Master self-update is not available in this build — the Backups &amp; Updates page lists exactly what it still needs.</p>
        </div>

        <div className="space-y-2">
            <h3 className="text-slate-900 dark:text-white font-bold text-sm uppercase">Maintenance windows &amp; Watchdog v2</h3>
            <p className="text-slate-600 text-xs">Create maintenance windows (whole fleet, one node, or one tag) from the Maintenance Windows page. Alerts inside a window are muted but recorded, Watchdog restarts pause, and deleting a node cancels its windows. Ending a window early is the break-glass override and is recorded in the audit log. If a service restarts 5 times in 10 minutes, Watchdog v2 halts auto-heal for it instead of restarting forever; resume it from the Watchdog status once the cause is fixed. Restarts are never issued when the disk is 95% full or inside a maintenance window, and master-issued restarts wait 30, then 60, 120, then 300 seconds between attempts.</p>
        </div>
      </div>
    )
  },
  "troubleshooting": {
    title: "Troubleshooting",
    icon: <AlertCircle className="h-6 w-6 text-orange-700 dark:text-orange-400" />,
    content: (
      <div className="space-y-6">
        <p className="text-slate-600 dark:text-slate-400">Common problems and their solutions.</p>
        
        <div className="space-y-3">
            <ErrorRow code="BACKEND_UNREACHABLE" fix="Check the backend is running and reachable on the backend port (default 8001)." />
            <ErrorRow code="SESSION_EXPIRED" fix="Log in again; sessions expire after 12 hours." />
            <ErrorRow code="AGENT_OFFLINE" fix="On the node, check systemctl status server-doctor-agent and confirm the installer token is still valid." />
        </div>
      </div>
    )
  }
};

export default function Help() {
  const [activeGuide, setActiveGuide] = useState<string | null>(null);

  return (
    <div className="space-y-6 pb-10">
      
      {/* HEADER WITH BACK BUTTON LOGIC — slim; big title removed */}
      <div className="flex justify-between items-center bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 px-6 py-4 rounded-2xl">
        <div className="flex items-center gap-4">
           {activeGuide ? (
              <Button onClick={() => setActiveGuide(null)} variant="ghost" className="h-10 w-10 p-0 rounded-full hover:bg-slate-100 dark:hover:bg-white/10">
                 <ChevronLeft className="h-6 w-6 text-slate-900 dark:text-white" />
              </Button>
           ) : (
              <div className="p-3 bg-cyan-500/10 rounded-2xl border border-cyan-500/20 text-cyan-700 dark:text-cyan-400">
                 <FileText className="h-6 w-6" />
              </div>
           )}
           <div>
              <p className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">
                 {activeGuide ? docsData[activeGuide].title : "Documentation Center"}
              </p>
           </div>
        </div>

        {!activeGuide && (
            <div className="relative w-64 hidden md:block">
               <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600" />
               <input className="w-full bg-white/80 dark:bg-slate-900/50 border border-slate-200 dark:border-white/10 rounded-xl pl-10 pr-4 py-2 text-xs text-slate-900 dark:text-white outline-none focus:border-cyan-500/50 transition-all" placeholder="Search docs..." />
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
             icon={<Book className="h-6 w-6 text-cyan-700 dark:text-cyan-400" />} 
             onClick={() => setActiveGuide("getting-started")}
           />
           <DocCard 
             id="auto-healing" 
             title="Auto-Healing Guide" 
             desc="Configure rules for automatic service recovery." 
             icon={<Zap className="h-6 w-6 text-purple-700 dark:text-purple-400" />} 
             onClick={() => setActiveGuide("auto-healing")}
           />
           <DocCard 
             id="api-reference" 
             title="API Reference" 
             desc="Connect external tools via Server Doctor API." 
             icon={<Code className="h-6 w-6 text-blue-700 dark:text-blue-400" />} 
             onClick={() => setActiveGuide("api-reference")}
           />
           <DocCard 
             id="troubleshooting" 
             title="Troubleshooting" 
             desc="Common error codes and solutions." 
             icon={<AlertCircle className="h-6 w-6 text-orange-700 dark:text-orange-400" />} 
             onClick={() => setActiveGuide("troubleshooting")}
           />
           <DocCard 
             id="setup-backups" 
             title="Backups & Updates" 
             desc="Verified backups, staged updates, maintenance windows." 
             icon={<Book className="h-6 w-6 text-green-700 dark:text-green-400" />} 
             onClick={() => setActiveGuide("setup-backups")}
           />
        </div>
      ) : (
        /* ARTICLE VIEW */
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 min-h-[500px] animate-in fade-in slide-in-from-bottom-4 duration-300">
           <div className="max-w-3xl">
              {docsData[activeGuide].content}
           </div>
           
           <div className="mt-12 pt-8 border-t border-slate-200 dark:border-white/5 flex gap-4">
              <Button onClick={() => setActiveGuide(null)} className="bg-cyan-700 hover:bg-cyan-800 text-white uppercase text-[10px] font-black tracking-widest">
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
          className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-8 rounded-[2rem] hover:bg-slate-50 hover:border-cyan-500/30 transition-all cursor-pointer group relative overflow-hidden"
        >
            <div className="absolute top-0 right-0 p-8 opacity-5 group-hover:scale-110 transition-transform duration-500">
                {icon}
            </div>
            <div className="p-4 bg-white/80 dark:bg-slate-900/50 rounded-2xl w-fit mb-6 border border-slate-200 dark:border-white/5 group-hover:border-cyan-500/20 transition-colors">
                {icon}
            </div>
            <h3 className="text-xl font-black text-slate-900 uppercase italic tracking-tighter mb-2 group-hover:text-cyan-700 dark:group-hover:text-cyan-400 transition-colors">{title}</h3>
            <p className="text-xs text-slate-600 font-medium leading-relaxed max-w-xs">{desc}</p>
        </div>
    )
}

function Endpoint({ method, path, desc }: any) {
    const colors: any = { GET: "text-blue-700 dark:text-blue-400", POST: "text-green-700 dark:text-green-400", DELETE: "text-red-700 dark:text-red-400", WS: "text-purple-700 dark:text-purple-400" };
    return (
        <div className="p-4 bg-black/40 border border-slate-200 dark:border-white/5 rounded-xl font-mono text-xs flex flex-col md:flex-row md:items-center gap-4">
            <span className={`font-black ${colors[method]}`}>{method}</span>
            <span className="text-slate-900 dark:text-white bg-slate-100 dark:bg-white/10 px-2 py-0.5 rounded">{path}</span>
            <span className="text-slate-600 md:ml-auto">// {desc}</span>
        </div>
    )
}

function ErrorRow({ code, fix }: any) {
    return (
        <div className="p-4 bg-red-500/5 border border-red-500/10 rounded-xl flex justify-between items-center">
            <span className="font-black text-red-700 dark:text-red-400 text-xs">{code}</span>
            <span className="text-slate-600 dark:text-slate-400 text-xs">{fix}</span>
        </div>
    )
}
