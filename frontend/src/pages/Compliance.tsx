import { useState, useEffect } from "react";
import { Server, Key, Calendar, RefreshCw, Lock, CheckCircle2, Building2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { API_BASE as BACKEND_URL, authHeaders } from "@/lib/api";

export default function Compliance() {
  const [licData, setLicData] = useState<any>({});
  const [syncing, setSyncing] = useState(false);

  // Tera Server Doctor backend port

  const fetchLicenseData = async () => {
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/status`, { headers: authHeaders() });
      const data = await res.json();
      setLicData(data);
    } catch (error) {
      console.error("Failed to fetch license data");
    }
  };

  useEffect(() => {
    fetchLicenseData();
  }, []);

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/sync`, {
        method: "POST"
      });
      const data = await res.json();
      // Honest message from the backend: when the licence server cannot
      // be reached, nothing changes and monitoring continues. That is a
      // normal outcome, not a failure.
      toast.info(data.message || "Sync finished.");
      await fetchLicenseData(); // Refresh UI in case the sync updated the expiry
    } catch (error) {
      toast.info("Licence server unreachable. Local licence data is unchanged. Monitoring continues.");
    }
    setTimeout(() => setSyncing(false), 800);
  };

  // Phase 3 (licence honesty): the badge states the real licence status.
  // It never claims the system is "authorized" when no licence is
  // installed — the free tier is a legitimate state, and monitoring
  // works in every state.
  const statusLabel = licData.status === "ACTIVE" ? "Licence Active"
    : licData.status === "GRACE" ? "Licence in grace period"
    : licData.status === "EXPIRED" ? "Licence expired — monitoring continues"
    : licData.status === "REVOKED" ? "Licence revoked — monitoring continues"
    : "Free tier — no licence key";

  return (
    <div className="p-8 space-y-8 animate-in fade-in duration-500 max-w-5xl mx-auto">
      
      {/* Page Header — slim; big title removed, license status kept */}
      <div className="flex items-center justify-end">
        <div className="flex items-center gap-3 bg-green-500/10 border border-green-500/20 px-4 py-2 rounded-lg">
           <CheckCircle2 className="h-5 w-5 text-green-700 dark:text-green-400" />
           <span className="text-green-700 dark:text-green-400 font-bold text-xs uppercase tracking-widest">{statusLabel}</span>
        </div>
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Col: License Details (Read-Only) */}
        <div className="lg:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200/60 dark:border-slate-800/60 rounded-2xl p-6 shadow-xl relative overflow-hidden">
          <div className="absolute top-0 right-0 p-32 bg-cyan-500/5 blur-[100px] pointer-events-none rounded-full"></div>
          
          <div className="space-y-6 relative z-10">
             {/* Licensed Entity */}
             <div className="space-y-2">
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2">
                  <Building2 className="h-3.5 w-3.5" /> Licensed Entity
                </label>
                <Input disabled className="bg-white/80 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-cyan-700 dark:text-cyan-400 font-bold h-12" value={licData.company || "Free tier (no licence key)"} />
             </div>

             <div className="grid grid-cols-2 gap-6">
                {/* Hardware Key */}
                <div className="space-y-2">
                   <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2">
                     <Server className="h-3.5 w-3.5" /> Hardware Fingerprint
                   </label>
                   <Input disabled className="bg-white/80 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 font-mono text-xs h-12" value={licData.hw_key || ""} />
                </div>
                {/* Expiry Date */}
                <div className="space-y-2">
                   <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2">
                     <Calendar className="h-3.5 w-3.5" /> Valid Until
                   </label>
                   <Input disabled className="bg-white/80 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 font-mono text-xs h-12" value={licData.expiry || ""} />
                </div>
             </div>

             {/* License Key (Round 4, 2026-11-21: full key, unmasked —
                 the Licence page mirrors the License Manager form, so
                 no masking anywhere) */}
             <div className="space-y-2">
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2">
                  <Key className="h-3.5 w-3.5" /> DeepSoftwares Licence Key
                </label>
                <div className="relative">
                  <Lock className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600" />
                  <Input disabled className="pl-11 bg-white/80 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 font-mono tracking-widest h-12" value={licData.software_key || licData.key_masked || ""} />
                </div>
             </div>
          </div>
        </div>

        {/* Right Col: Actions & EULA */}
        <div className="space-y-6">
          {/* Sync Card */}
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200/60 dark:border-slate-800/60 rounded-2xl p-6 shadow-xl flex flex-col items-center text-center justify-center space-y-4">
             <div className="h-16 w-16 bg-white dark:bg-slate-900 rounded-full flex items-center justify-center border border-cyan-500/20">
                <RefreshCw className={`h-6 w-6 text-cyan-700 dark:text-cyan-400 ${syncing ? 'animate-spin' : ''}`} />
             </div>
             <div>
                <h3 className="text-slate-900 dark:text-white font-bold text-sm">Licence Server Sync (optional)</h3>
                <p className="text-slate-600 text-[10px] uppercase tracking-widest mt-1 px-4 leading-relaxed">
                  Refresh licence details from the licence server. The licence is verified locally on this server, so a server that cannot be reached changes nothing and monitoring continues.
                </p>
             </div>
             <Button 
               onClick={handleSync} 
               disabled={syncing}
               className="w-full bg-cyan-950 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-900 border border-cyan-800 mt-2 font-bold text-xs uppercase tracking-widest"
             >
               {syncing ? "Synchronizing..." : "Update License"}
             </Button>
          </div>

          {/* Legal Card */}
          <div className="bg-white/70 dark:bg-slate-900/40 border border-slate-200/60 dark:border-slate-800/60 rounded-2xl p-5">
             <p className="text-slate-600 text-[9px] uppercase tracking-widest leading-loose text-justify">
               This software is licensed to the registered entity. Monitoring of enrolled nodes continues, but a lapsed or revoked licence locks sign-in and the dashboard once the 30-day grace period ends; enrolment of new nodes is limited above the limit shown.
             </p>
          </div>
        </div>

      </div>
    </div>
  );
}
